"""service-connect-without-namespace-registers-in-cluster-default-namespace."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-connect-without-namespace-registers-in-cluster-default-namespace"
GROUP = "service-connect-defaults"
SERVICES = ["ecs", "servicediscovery"]

_SD_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]
# AWS-published base image pinned by digest; desiredCount 0 runs no task, so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _wait_for(read, ok, what: str, budget_s: float = 240.0):
    """Read until ``ok(value)``; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _sd_operation(sd, op_id: str, what: str) -> dict:
    op = _wait_for(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what,
    )
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"{what} ended {op['Status']}: {op.get('ErrorMessage')!r}")
    return op


def _namespace(ctx, sd, label: str) -> tuple[str, str]:
    """Create an HTTP namespace, register its delete, and return ``(id, arn)``."""
    name = ctx.unique_name(f"sim2real-xsvc-scdflt-{label}-")
    op_id = sd.create_http_namespace(Name=name, Tags=_SD_TAGS)["OperationId"]
    ns_id = _sd_operation(sd, op_id, f"creation of namespace {name}")["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_gone_ok(
        lambda i=ns_id: _sd_operation(sd, sd.delete_namespace(Id=i)["OperationId"], f"deletion of {i}"),
        "NamespaceNotFound",
    ))
    return ns_id, sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]


def _stop_service(ecs, cluster: str, service: str) -> None:
    """Delete the ECS service unless it already reads INACTIVE, then wait until it does."""
    found = ecs.describe_services(cluster=cluster, services=[service])["services"]
    if all(s["status"] == "INACTIVE" for s in found):
        return
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _wait_for(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda svcs: all(s["status"] == "INACTIVE" for s in svcs),
        f"service {service} to read INACTIVE",
    )


def _drop_discovery(ecs, sd, cluster: str, service: str, srv_id: str) -> None:
    _stop_service(ecs, cluster, service)
    _gone_ok(lambda: sd.delete_service(Id=srv_id), "ServiceNotFound")()


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _listed(sd, ns_id: str) -> list[tuple[str, str]]:
    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    return sorted((s["Id"], s["Name"]) for page in pages for s in page["Services"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Service Connect configuration that names no namespace uses the cluster's default: ECS
    creates the Cloud Map service there, named after the port, and none in another namespace.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectConfiguration.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-concepts.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    default_id, default_arn = _namespace(ctx, sd, "dflt")
    other_id, _ = _namespace(ctx, sd, "other")

    cluster = ctx.unique_name("sim2real-xsvc-scdflt-cl-")
    ecs.create_cluster(clusterName=cluster, serviceConnectDefaults={"namespace": default_arn}, tags=_ECS_TAGS)
    ctx.on_cleanup(_gone_ok(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))
    _wait_for(
        lambda: ecs.describe_clusters(clusters=[cluster], include=["ATTACHMENTS"])["clusters"][0],
        lambda c: c["status"] == "ACTIVE"
        and all(a["status"] == "ATTACHED" for a in c.get("attachments", []) if a["type"] == "sc"),
        f"cluster {cluster} to be ACTIVE with its default namespace attached",
    )

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-scdflt-td-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "ledger",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [{"name": "ledger", "containerPort": 7070, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=_ECS_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: _drop_task_definition(ecs, a))

    service = ctx.unique_name("sim2real-xsvc-scdflt-sv-")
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
            "services": [{"portName": "ledger", "clientAliases": [{"port": 7070}]}],
        },
        tags=_ECS_TAGS,
    )
    ctx.on_cleanup(lambda c=cluster, s=service: _stop_service(ecs, c, s))

    deployment = _wait_for(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"][0]["deployments"][0],
        lambda d: len(d.get("serviceConnectResources") or []) == 1,
        "the deployment's Service Connect resource",
    )
    assert deployment["serviceConnectConfiguration"]["namespace"] == default_arn, (
        f"the deployment uses namespace {deployment['serviceConnectConfiguration'].get('namespace')!r}; "
        "expected the cluster's default"
    )
    resource = deployment["serviceConnectResources"][0]
    srv_id = resource["discoveryArn"].rsplit("/", 1)[-1]
    ctx.on_cleanup(lambda i=srv_id: _drop_discovery(ecs, sd, cluster, service, i))
    assert resource["discoveryName"] == "ledger", f"the discovery name is {resource['discoveryName']!r}"

    got = sd.get_service(Id=srv_id)["Service"]
    assert (got["NamespaceId"], got["Name"], got["Arn"]) == (default_id, "ledger", resource["discoveryArn"]), (
        f"Cloud Map reads service {srv_id} as {got['Name']!r} in namespace {got['NamespaceId']!r}; "
        "expected 'ledger' in the cluster's default namespace"
    )
    listed = _wait_for(lambda: _listed(sd, default_id), lambda s: s != [], "the default namespace's services")
    assert listed == [(srv_id, "ledger")], f"the default namespace lists {listed!r}"
    assert _listed(sd, other_id) == [], f"a namespace the service never named lists {_listed(sd, other_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
