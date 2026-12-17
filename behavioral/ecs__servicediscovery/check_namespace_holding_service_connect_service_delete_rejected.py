"""namespace-holding-service-connect-service-delete-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "namespace-holding-service-connect-service-delete-rejected"
GROUP = "service-connect-namespace"
SERVICES = ["ecs", "servicediscovery"]

_SD_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]
# AWS-published base image pinned by digest; the service runs no task, so nothing pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _until(read, done, what: str, budget_s: float = 240.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _guard(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _operation(sd, op_id: str, what: str) -> dict:
    op = _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what,
    )
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"{what} ended {op['Status']}: {op.get('ErrorMessage')!r}")
    return op


def _http_namespace(ctx, sd, label: str) -> tuple[str, str]:
    """Create an HTTP namespace, register its delete, and return ``(id, arn)``."""
    name = ctx.unique_name(f"sim2real-xsvc-scuse-{label}-")
    op_id = sd.create_http_namespace(Name=name, Tags=_SD_TAGS)["OperationId"]
    ns_id = _operation(sd, op_id, f"creation of namespace {name}")["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_guard(lambda i=ns_id: _remove_namespace(sd, i), "NamespaceNotFound"))
    return ns_id, sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]


def _remove_namespace(sd, ns_id: str) -> None:
    op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
    _operation(sd, op_id, f"deletion of namespace {ns_id}")


def _remove_ecs_service(ecs, cluster: str, service: str) -> None:
    """Delete the service and read it INACTIVE, so nothing in ECS still holds its Cloud Map service."""
    try:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundException":
            return
        raise
    if all(s["status"] == "INACTIVE" for s in found):
        return
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _until(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda found: all(s["status"] == "INACTIVE" for s in found),
        f"service {service} to read INACTIVE",
    )


def _release_cloud_map_service(ecs, sd, cluster: str, service: str, srv_id: str) -> None:
    _remove_ecs_service(ecs, cluster, service)
    _guard(lambda: sd.delete_service(Id=srv_id), "ServiceNotFound")()


def _remove_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _services_in(sd, ns_id: str) -> list[str]:
    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    return sorted(s["Id"] for page in pages for s in page["Services"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Map refuses to delete a namespace that holds the Cloud Map service an ECS Service
    Connect service created there, and keeps it; once that service is gone, the same delete succeeds.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/api/API_DeleteNamespace.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-concepts.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    held_id, held_arn = _http_namespace(ctx, sd, "held")
    empty_id, _ = _http_namespace(ctx, sd, "empty")

    cluster = ctx.unique_name("sim2real-xsvc-scuse-cl-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(_guard(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-scuse-td-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "api",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [{"name": "api", "containerPort": 8443, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=_ECS_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: _remove_task_definition(ecs, a))

    service = ctx.unique_name("sim2real-xsvc-scuse-sv-")
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=td_arn,
        desiredCount=0,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids[:2]),
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "DISABLED",
        }},
        serviceConnectConfiguration={
            "enabled": True,
            "namespace": held_arn,
            "services": [{"portName": "api", "clientAliases": [{"port": 8443}]}],
        },
        tags=_ECS_TAGS,
    )
    ctx.on_cleanup(lambda c=cluster, s=service: _remove_ecs_service(ecs, c, s))

    resources = _until(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"][0]["deployments"][0].get(
            "serviceConnectResources"
        ) or [],
        lambda r: len(r) == 1,
        "the deployment's Service Connect resource",
    )
    srv_id = resources[0]["discoveryArn"].rsplit("/", 1)[-1]
    # The ECS service lets go of its Cloud Map service first, then that service is deleted.
    ctx.on_cleanup(lambda i=srv_id: _release_cloud_map_service(ecs, sd, cluster, service, i))
    assert _until(lambda: _services_in(sd, held_id), lambda ids: ids != [], "the Cloud Map service") == [srv_id], (
        f"namespace {held_id} lists services {_services_in(sd, held_id)!r}; expected only {srv_id!r}"
    )

    _remove_namespace(sd, empty_id)
    gone = _refusal(lambda: sd.get_namespace(Id=empty_id))
    assert gone == ("NamespaceNotFound", ""), f"the deleted empty namespace still reads as {gone!r}"

    got = _refusal(lambda: sd.delete_namespace(Id=held_id))
    assert got == ("ResourceInUse", "Namespace has associated services; delete the services before deleting the namespace"), (
        f"deleting the namespace that holds a Service Connect service answered {got!r}"
    )
    kept = sd.get_namespace(Id=held_id)["Namespace"]
    assert kept["Arn"] == held_arn, f"the refused namespace now reads as {kept['Arn']!r}"
    assert _services_in(sd, held_id) == [srv_id], (
        f"after the refusal the namespace lists {_services_in(sd, held_id)!r}; expected {srv_id!r}"
    )

    _release_cloud_map_service(ecs, sd, cluster, service, srv_id)
    _until(lambda: _services_in(sd, held_id), lambda ids: ids == [], f"namespace {held_id} to hold no service")
    _remove_namespace(sd, held_id)
    after = _refusal(lambda: sd.get_namespace(Id=held_id))
    assert after == ("NamespaceNotFound", ""), f"the namespace, once emptied and deleted, reads as {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
