"""service-connect-discovery-name-over-64-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-connect-discovery-name-over-64-characters-rejected"
GROUP = "service-connect"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; desiredCount 0 means no task ever pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_LIMIT = 64
# Cloud Map's DNS-label pattern caps a single-label service name at 63 characters, below ECS's 64.
_LONGEST_ACCEPTED = 63
_INVALID_NAME = (
    "The discovery name that you provided is invalid. This must be unique within the AWS Cloud Map "
    "namespace. Up to 64 characters are allowed. The characters can include lowercase letters, numbers, "
    "underscores (_), and hyphens (-). A hyphen can\u2019t be the first character."
)
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAG = [{"key": "sim2real", "value": CHECK}]


def _expect_refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; if it succeeds the check fails with the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, yet it returned {result!r}")


def _await(read, done, *, what: str, budget_s: float):
    """Repeat ``read`` until ``done`` accepts its value, failing with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not seen within {budget_s:.0f}s, last value {value!r}")
        time.sleep(2.0)


def _cloud_map_names(sd, ns_id: str) -> list[str]:
    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    return sorted(s["Name"] for page in pages for s in page["Services"])


def _teardown_namespace(sd, ns_id: str) -> None:
    """Delete any Cloud Map service still in the check's namespace, then the namespace."""
    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    for svc_id in [s["Id"] for page in pages for s in page["Services"]]:
        try:
            sd.delete_service(Id=svc_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceNotFound":
                raise
    try:
        op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NamespaceNotFound":
            return
        raise
    _await(
        lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
        lambda s: s in ("SUCCESS", "FAIL"),
        what="namespace deletion",
        budget_s=60.0,
    )


def _teardown_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the check's ECS service and wait for INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    _await(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda s: not s or s[0]["status"] == "INACTIVE",
        what=f"{service} INACTIVE",
        budget_s=90.0,
    )


def _teardown_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses a Service Connect discoveryName of 65 characters and creates nothing,
    while the same request with a 63-character name creates the service and its Cloud Map service.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectService.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    op_id = sd.create_http_namespace(Name=ctx.unique_name("sim2real-scln-"), Tags=_TAG)["OperationId"]
    op = _await(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what="namespace creation",
        budget_s=120.0,
    )
    assert op["Status"] == "SUCCESS", f"namespace creation ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _teardown_namespace(sd, ns_id))
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]

    cluster = ctx.unique_name("sim2real-sclc-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-sclt-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "svc",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [{"name": "svc", "containerPort": 8000, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=_ECS_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _teardown_task_definition(ecs, td_arn))

    stem = ctx.unique_name("d")
    longest = (stem + "x" * _LIMIT)[:_LONGEST_ACCEPTED]
    over_limit = (stem + "y" * _LIMIT)[: _LIMIT + 1]
    service = ctx.unique_name("sim2real-scls-")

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
                "services": [{"portName": "svc", "discoveryName": discovery, "clientAliases": [{"port": 8000}]}],
            },
            tags=_ECS_TAG,
        )

    ctx.on_cleanup(lambda: _teardown_service(ecs, cluster, service))
    got = _expect_refusal(lambda: _create(over_limit))
    assert got == ("ClientException", _INVALID_NAME), f"refusal of a 65-character name was {got!r}"

    absent = ecs.describe_services(cluster=cluster, services=[service])
    assert absent["services"] == [] and [f["reason"] for f in absent["failures"]] == ["MISSING"], (
        f"the refused service should not exist; got services={absent['services']!r} failures={absent['failures']!r}"
    )
    assert _cloud_map_names(sd, ns_id) == [], "the refused request left a Cloud Map service in the namespace"

    made = _create(longest)["service"]
    assert made["status"] == "ACTIVE", (
        f"a {_LONGEST_ACCEPTED}-character discoveryName should be accepted, status {made['status']!r}"
    )
    names = _await(
        lambda: _cloud_map_names(sd, ns_id),
        lambda n: bool(n),
        what=f"the {_LONGEST_ACCEPTED}-character Cloud Map service",
        budget_s=120.0,
    )
    assert names == [longest], (
        f"namespace lists {names!r}, expected the {_LONGEST_ACCEPTED}-character name {longest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
