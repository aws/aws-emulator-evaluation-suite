"""service-connect-rejects-port-name-absent-from-task-definition."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-connect-rejects-port-name-absent-from-task-definition"
GROUP = "service-connect"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; desiredCount 0 means no task ever pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAG = [{"key": "sim2real", "value": CHECK}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _settle(read, done, *, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _remove_namespace(sd, ns_id: str) -> None:
    """Delete the check's namespace, first removing Cloud Map services left in it."""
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
    _settle(
        lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
        lambda s: s in ("SUCCESS", "FAIL"),
        what="namespace deletion",
        budget_s=60.0,
    )


def _remove_service(ecs, cluster: str, service: str) -> None:
    """Force-delete an ECS service the check created and wait for it to read INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    _settle(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda s: not s or s[0]["status"] == "INACTIVE",
        what=f"service {service} INACTIVE",
        budget_s=90.0,
    )


def _remove_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses a Service Connect portName that no port mapping in the task definition
    carries, and creates no service; the same request naming the mapped port is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectService.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    op_id = sd.create_http_namespace(Name=ctx.unique_name("sim2real-scpn-"), Tags=_TAG)["OperationId"]
    op = _settle(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what="namespace creation",
        budget_s=120.0,
    )
    assert op["Status"] == "SUCCESS", f"namespace creation ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _remove_namespace(sd, ns_id))
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]

    cluster = ctx.unique_name("sim2real-scpc-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-scpt-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "web",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [{"name": "http", "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=_ECS_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _remove_task_definition(ecs, td_arn))

    service = ctx.unique_name("sim2real-scps-")

    def _create(port_name: str):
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
                "services": [{"portName": port_name, "clientAliases": [{"port": 8080}]}],
            },
            tags=_ECS_TAG,
        )

    ctx.on_cleanup(lambda: _remove_service(ecs, cluster, service))
    unmapped = "grpc"
    got = _refusal(lambda: _create(unmapped))
    want = ("ClientException", f"portName({unmapped}) does not refer to any named PortMapping in the container definitions.")
    assert got == want, f"refusal was {got!r}, expected {want!r}"

    absent = ecs.describe_services(cluster=cluster, services=[service])
    assert absent["services"] == [] and [f["reason"] for f in absent["failures"]] == ["MISSING"], (
        f"after the refusal the service should not exist; DescribeServices returned "
        f"services={absent['services']!r} failures={absent['failures']!r}"
    )

    created = _create("http")["service"]
    assert (created["serviceName"], created["status"]) == (service, "ACTIVE"), (
        f"naming the mapped port should create an ACTIVE service, got "
        f"{created['serviceName']!r} in status {created['status']!r}"
    )
    names = _settle(
        lambda: [r["discoveryName"] for r in ecs.describe_services(cluster=cluster, services=[service])
                 ["services"][0]["deployments"][0].get("serviceConnectResources") or []],
        lambda n: bool(n),
        what="the accepted service's Service Connect resource",
        budget_s=120.0,
    )
    assert names == ["http"], f"the accepted service exposes discovery names {names!r}, expected ['http']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
