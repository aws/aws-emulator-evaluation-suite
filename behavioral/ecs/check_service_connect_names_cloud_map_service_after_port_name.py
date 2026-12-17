"""service-connect-names-cloud-map-service-after-port-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-connect-names-cloud-map-service-after-port-name"
GROUP = "service-connect"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; desiredCount 0 means no task ever pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAG = [{"key": "sim2real", "value": CHECK}]


def _wait(read, done, *, what: str, budget_s: float = 180.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _operation_target(sd, op_id: str, *, budget_s: float) -> str:
    """The namespace id a Cloud Map operation produced, once it has succeeded."""
    op = _wait(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what=f"Cloud Map operation {op_id}",
        budget_s=budget_s,
    )
    assert op["Status"] == "SUCCESS", f"namespace operation ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    return op["Targets"]["NAMESPACE"]


def _drop_namespace(sd, ns_id: str) -> None:
    """Delete the namespace after removing any Cloud Map service still in it."""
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
    _wait(
        lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
        lambda s: s in ("SUCCESS", "FAIL"),
        what="namespace deletion",
        budget_s=60.0,
    )


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the ECS service and wait until it reads back INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    _wait(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda s: not s or s[0]["status"] == "INACTIVE",
        what=f"service {service} to become INACTIVE",
        budget_s=90.0,
    )


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Service Connect names each Cloud Map service it creates after the port mapping unless a
    discoveryName overrides it; the deployment reports both, and Cloud Map holds them in the namespace.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectService.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-concepts.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    net = ctx.network()

    ns_name = ctx.unique_name("sim2real-scns-")
    op_id = sd.create_http_namespace(Name=ns_name, Tags=_TAG)["OperationId"]
    ns_id = _operation_target(sd, op_id, budget_s=120.0)
    ctx.on_cleanup(lambda: _drop_namespace(sd, ns_id))
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]

    cluster = ctx.unique_name("sim2real-sccl-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster))

    family = ctx.unique_name("sim2real-sctd-")
    td_arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "server",
            "image": _IMAGE,
            "essential": True,
            "portMappings": [
                {"name": "orders", "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"},
                {"name": "metrics", "containerPort": 9090, "protocol": "tcp", "appProtocol": "http"},
            ],
        }],
        tags=_ECS_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, td_arn))

    override = ctx.unique_name("stats-")[:40]
    service = ctx.unique_name("sim2real-scsv-")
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
            "namespace": ns_arn,
            "services": [
                {"portName": "orders", "clientAliases": [{"port": 8080}]},
                {"portName": "metrics", "discoveryName": override, "clientAliases": [{"port": 9090}]},
            ],
        },
        tags=_ECS_TAG,
    )
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    def _resources():
        svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
        return svc["deployments"][0].get("serviceConnectResources") or []

    resources = _wait(_resources, lambda r: len(r) == 2, what="two Service Connect resources on the deployment")
    by_name = {r["discoveryName"]: r["discoveryArn"] for r in resources}
    assert set(by_name) == {"orders", override}, (
        f"discovery names were {sorted(by_name)!r}; expected the port name 'orders' and the override {override!r}"
    )
    arn_form = re.compile(rf"^arn:aws[a-z-]*:servicediscovery:{ctx.region}:{ctx.account}:service/(srv-[a-z0-9]+)$")
    ids = {}
    for name, arn in by_name.items():
        m = arn_form.match(arn)
        assert m, f"discoveryArn for {name!r} is not a Cloud Map service ARN in this account and Region: {arn!r}"
        ids[name] = m.group(1)

    for name, svc_id in ids.items():
        got = sd.get_service(Id=svc_id)["Service"]
        assert (got["Name"], got["NamespaceId"], got["Arn"]) == (name, ns_id, by_name[name]), (
            f"Cloud Map service {svc_id} reads back as name {got['Name']!r} in namespace "
            f"{got['NamespaceId']!r}; expected {name!r} in the check's namespace"
        )

    pages = sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    )
    listed = sorted(s["Name"] for page in pages for s in page["Services"])
    assert listed == sorted(["orders", override]), (
        f"the namespace lists Cloud Map services {listed!r}; expected exactly 'orders' and {override!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
