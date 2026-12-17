"""service-connect-rejects-discovery-name-with-leading-hyphen."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-connect-rejects-discovery-name-with-leading-hyphen"
GROUP = "service-connect"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; desiredCount 0 means no task ever pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_REFUSAL = (
    "ClientException",
    "The discovery name that you provided is invalid. This must be unique within the AWS Cloud Map "
    "namespace. Up to 64 characters are allowed. The characters can include lowercase letters, numbers, "
    "underscores (_), and hyphens (-). A hyphen can’t be the first character.",
)
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAG = [{"key": "sim2real", "value": CHECK}]


def _code_and_message(fn) -> tuple[str, str]:
    """Run ``fn`` expecting an API refusal and return it; an accepted call is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"no refusal: the request was accepted and returned {result!r}")


def _poll(read, done, *, what: str, budget_s: float):
    """Call ``read`` until ``done`` is true of its value, raising with the last one past the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up on {what} after {budget_s:.0f}s; last value {value!r}")
        time.sleep(2.0)


def _registered(sd, ns_id: str) -> list[dict]:
    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    return [s for page in pages for s in page["Services"]]


def _clear_namespace(sd, ns_id: str) -> None:
    """Delete Cloud Map services the check's namespace still holds, then the namespace."""
    for svc in _registered(sd, ns_id):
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
    _poll(
        lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
        lambda s: s in ("SUCCESS", "FAIL"),
        what="namespace deletion",
        budget_s=60.0,
    )


def _retire_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the check's ECS service, then wait until it reads INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    _poll(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda s: not s or s[0]["status"] == "INACTIVE",
        what=f"{service} reaching INACTIVE",
        budget_s=90.0,
    )


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Service Connect discoveryName that begins with a hyphen is refused and nothing is created;
    the same name with the hyphen moved inside it is accepted and becomes the Cloud Map service name.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectService.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    op_id = sd.create_http_namespace(Name=ctx.unique_name("sim2real-schy-"), Tags=_TAG)["OperationId"]
    op = _poll(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what="namespace creation",
        budget_s=120.0,
    )
    assert op["Status"] == "SUCCESS", f"namespace creation ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _clear_namespace(sd, ns_id))
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]

    cluster = ctx.unique_name("sim2real-schc-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-scht-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "backend",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [{"name": "rpc", "containerPort": 7000, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=_ECS_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, td_arn))

    body = ctx.unique_name("ledger")[:30]
    leading = "-" + body
    inner = body[:1] + "-" + body[1:]
    service = ctx.unique_name("sim2real-schs-")

    def _create(discovery: str):
        return ecs.create_service(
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
                "namespace": ns_arn,
                "services": [{"portName": "rpc", "discoveryName": discovery, "clientAliases": [{"port": 7000}]}],
            },
            tags=_ECS_TAG,
        )

    ctx.on_cleanup(lambda: _retire_service(ecs, cluster, service))
    got = _code_and_message(lambda: _create(leading))
    assert got == _REFUSAL, f"a discoveryName starting with '-' was refused as {got!r}, expected {_REFUSAL!r}"

    gone = ecs.describe_services(cluster=cluster, services=[service])
    assert gone["services"] == [] and [f["reason"] for f in gone["failures"]] == ["MISSING"], (
        f"the refused service must not exist; got services={gone['services']!r} failures={gone['failures']!r}"
    )
    leftover = [s["Name"] for s in _registered(sd, ns_id)]
    assert leftover == [], f"the refused request registered Cloud Map services {leftover!r}"

    accepted = _create(inner)["service"]
    assert accepted["status"] == "ACTIVE", f"an inner hyphen should be accepted; status {accepted['status']!r}"
    names = _poll(
        lambda: [s["Name"] for s in _registered(sd, ns_id)],
        lambda n: bool(n),
        what="the accepted Cloud Map service",
        budget_s=120.0,
    )
    assert names == [inner], f"namespace lists {names!r}, expected the accepted name {inner!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
