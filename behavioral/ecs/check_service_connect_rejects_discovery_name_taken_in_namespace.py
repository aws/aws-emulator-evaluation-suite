"""service-connect-rejects-discovery-name-taken-in-namespace."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-connect-rejects-discovery-name-taken-in-namespace"
GROUP = "service-connect"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; desiredCount 0 means no task ever pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAG = [{"key": "sim2real", "value": CHECK}]


def _rejected(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; an accepted call fails the check with its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _until(read, done, *, what: str, budget_s: float):
    """Poll ``read`` until ``done`` holds on its value; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(1.5)


def _namespace_services(sd, ns_id: str) -> list[dict]:
    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    return [s for page in pages for s in page["Services"]]


def _delete_namespace(sd, ns_id: str) -> None:
    """Remove Cloud Map services left in the namespace, then the namespace itself."""
    for svc in _namespace_services(sd, ns_id):
        try:
            sd.delete_service(Id=svc["Id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceNotFound":
                raise
    try:
        op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NamespaceNotFound":
            return
        raise
    _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
        lambda s: s in ("SUCCESS", "FAIL"),
        what="the namespace deletion to finish",
        budget_s=60.0,
    )


def _delete_service(ecs, cluster: str, service: str) -> None:
    """Force-delete one of the check's ECS services and wait until it reads INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    _until(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda s: not s or s[0]["status"] == "INACTIVE",
        what=f"{service} to read INACTIVE",
        budget_s=90.0,
    )


def _delete_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second Service Connect service whose discoveryName is already a Cloud Map service in the
    namespace is refused and adds nothing there; with a free discoveryName it is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectService.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    op_id = sd.create_http_namespace(Name=ctx.unique_name("sim2real-scdn-"), Tags=_TAG)["OperationId"]
    op = _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what="the namespace creation to finish",
        budget_s=120.0,
    )
    assert op["Status"] == "SUCCESS", f"namespace creation ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _delete_namespace(sd, ns_id))
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]

    cluster = ctx.unique_name("sim2real-scdc-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-scdt-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "api",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [{"name": "api", "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=_ECS_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _delete_task_definition(ecs, td_arn))

    taken = ctx.unique_name("catalog-")[:40]

    def _create(name: str, discovery: str, alias_port: int):
        return ecs.create_service(
            cluster=cluster,
            serviceName=name,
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
                "namespace": ns_arn,
                "services": [{"portName": "api", "discoveryName": discovery,
                              "clientAliases": [{"port": alias_port}]}],
            },
            tags=_ECS_TAG,
        )

    first = ctx.unique_name("sim2real-scd1-")
    _create(first, taken, 8080)
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, first))
    _until(
        lambda: sorted(s["Name"] for s in _namespace_services(sd, ns_id)),
        lambda names: names == [taken],
        what=f"Cloud Map service {taken!r} in the namespace",
        budget_s=120.0,
    )

    second = ctx.unique_name("sim2real-scd2-")
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, second))
    got = _rejected(lambda: _create(second, taken, 8081))
    want = ("ClientException", f"SC service is already used by {ns_arn}")
    assert got == want, f"refusal was {got!r}, expected {want!r}"

    absent = ecs.describe_services(cluster=cluster, services=[second])
    assert absent["services"] == [] and [f["reason"] for f in absent["failures"]] == ["MISSING"], (
        f"the refused service should not exist; got services={absent['services']!r} "
        f"failures={absent['failures']!r}"
    )
    still = sorted(s["Name"] for s in _namespace_services(sd, ns_id))
    assert still == [taken], f"after the refusal the namespace lists {still!r}, expected only {taken!r}"

    free = ctx.unique_name("inventory-")[:40]
    accepted = _create(second, free, 8081)["service"]
    assert accepted["status"] == "ACTIVE", f"a free discoveryName should be accepted, status {accepted['status']!r}"
    listed = _until(
        lambda: sorted(s["Name"] for s in _namespace_services(sd, ns_id)),
        lambda names: len(names) == 2,
        what="the second Cloud Map service",
        budget_s=120.0,
    )
    assert listed == sorted([taken, free]), f"namespace lists {listed!r}, expected {sorted([taken, free])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
