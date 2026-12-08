"""list-services-by-namespace-pages-one-service-at-a-time."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-services-by-namespace-pages-one-service-at-a-time"
GROUP = "pagination"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; the services keep zero tasks, so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_SERVICE_ARN = "arn:aws:ecs:{region}:{account}:service/{cluster}/{service}"


def _gone_ok(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _wait_for(read, done, ctx, what: str, floor_s: float = 30.0):
    """Re-read until ``done(value)`` holds, bounded by the check's remaining time."""
    deadline = time.monotonic() + 180.0
    left = ctx.time_left()
    if left is not None:
        deadline = min(deadline, time.monotonic() + max(floor_s, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time")
        time.sleep(2)


def _http_namespace(ctx, sd, name: str) -> str:
    op_id = sd.create_http_namespace(
        Name=name, Tags=[{"Key": "sim2real", "Value": "ns-paging"}]
    )["OperationId"]
    op = _wait_for(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        ctx,
        f"namespace {name} creation",
    )
    assert op["Status"] == "SUCCESS", f"namespace creation ended {op['Status']!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_gone_ok(lambda: sd.delete_namespace(Id=ns_id), "NamespaceNotFound"))
    return sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]


def _remove_service(ecs, cluster_arn: str, service_arn: str) -> None:
    try:
        ecs.delete_service(cluster=cluster_arn, service=service_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFoundException":
            return
        raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster_arn, services=[service_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListServicesByNamespace with maxResults=1 returns each Service Connect service of the
    namespace exactly once, one per page, with a nextToken on every page but the last, and leaves
    out a service in the same cluster that never joined the namespace.
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    sd = ctx.client("servicediscovery")
    marker = [{"Key": "sim2real", "Value": "ns-paging"}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.83.1.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    sg_id = ec2.create_security_group(
        VpcId=vpc_id,
        GroupName=ctx.unique_name("sim2real-ns-paging-"),
        Description="no ingress; services keep zero tasks",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(
        _gone_ok(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")
    )

    namespace_arn = _http_namespace(ctx, sd, ctx.unique_name("sim2real-ns-paging-"))
    assert namespace_arn.startswith(f"arn:aws:servicediscovery:{ctx.region}:{ctx.account}:namespace/ns-"), (
        "the namespace ARN does not name this account and Region"
    )

    cluster_name = ctx.unique_name("sim2real-ns-paging-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster_name, tags=[{"key": "sim2real", "value": "ns-paging"}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(
        _gone_ok(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException")
    )
    assert cluster_arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{cluster_name}", (
        "the cluster ARN is not the cluster/<name> form in this account and Region"
    )

    taskdef_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ns-paging-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "web",
            "image": _IMAGE,
            "essential": True,
            "command": ["sleep", "300"],
            "portMappings": [{"name": "web", "containerPort": 8080, "protocol": "tcp"}],
        }],
        tags=[{"key": "sim2real", "value": "ns-paging"}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire_taskdef(arn=taskdef_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire_taskdef)

    network = {"awsvpcConfiguration": {
        "subnets": [subnet_id], "securityGroups": [sg_id], "assignPublicIp": "DISABLED",
    }}
    joined, outsider = set(), None
    for role in ("member-a", "member-b", "outsider"):
        name = ctx.unique_name(f"sim2real-ns-paging-{role}-")
        extra = {}
        if role != "outsider":
            extra["serviceConnectConfiguration"] = {"enabled": True, "namespace": namespace_arn}
        arn = ecs.create_service(
            cluster=cluster_arn,
            serviceName=name,
            taskDefinition=taskdef_arn,
            desiredCount=0,
            launchType="FARGATE",
            networkConfiguration=network,
            tags=[{"key": "sim2real", "value": "ns-paging"}],
            **extra,
        )["service"]["serviceArn"]
        ctx.on_cleanup(lambda a=arn: _remove_service(ecs, cluster_arn, a))
        expected = _SERVICE_ARN.format(
            region=ctx.region, account=ctx.account, cluster=cluster_name, service=name
        )
        assert arn == expected, f"the {role} service ARN is not the long service/<cluster>/<name> form"
        if role == "outsider":
            outsider = arn
        else:
            joined.add(arn)

    _wait_for(
        lambda: set(ecs.list_services_by_namespace(namespace=namespace_arn, maxResults=100)["serviceArns"]),
        lambda arns: joined <= arns,
        ctx,
        "both Service Connect services listing in the namespace",
    )

    first = ecs.list_services_by_namespace(namespace=namespace_arn, maxResults=1)
    assert len(first["serviceArns"]) == 1, (
        f"maxResults=1 returned {len(first['serviceArns'])} services, expected 1"
    )
    assert first.get("nextToken"), "a full first page of 1 of 2 services carried no nextToken"

    second = ecs.list_services_by_namespace(
        namespace=namespace_arn, maxResults=1, nextToken=first["nextToken"]
    )
    assert len(second["serviceArns"]) == 1, (
        f"the second page returned {len(second['serviceArns'])} services, expected the 1 left"
    )
    assert "nextToken" not in second, (
        "the last page still carries a nextToken"
    )

    paged = first["serviceArns"] + second["serviceArns"]
    assert len(set(paged)) == 2, "the same service appeared on both pages"
    assert set(paged) == joined, (
        f"the pages held {len(set(paged) & joined)} of the 2 namespace members and "
        f"{len(set(paged) - joined)} other services"
    )
    assert outsider not in paged, "a service without Service Connect was listed in the namespace"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
