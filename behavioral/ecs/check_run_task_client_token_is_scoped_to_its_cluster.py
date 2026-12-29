"""run-task-client-token-is-scoped-to-its-cluster."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-client-token-is-scoped-to-its-cluster"
GROUP = "idempotency"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "e21d9648cbc2158506b0f7568656266afcdc76d9cc2d122b4161ac5f3c549f89"
)
_TAG = [{"Key": "sim2real", "Value": "run-task-token-scope"}]
_ECS_TAG = [{"key": "sim2real", "value": "run-task-token-scope"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, probe, what: str, cap_s: float = 240.0):
    """Poll ``probe()`` until it returns something truthy, backing off from 2 s."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    delay = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _stop(ctx, ecs, cluster: str, arn: str) -> None:
    """Stop the task and wait until it reads STOPPED."""
    ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _until(ctx, lambda: any(t.get("lastStatus") == "STOPPED" for t in ecs.describe_tasks(
        cluster=cluster, tasks=[arn])["tasks"]), "task reaching STOPPED in teardown", 300.0)


def _delete_group_once_free(ctx, ec2, sg: str, subnet: str) -> None:
    """Wait for every task interface to leave the subnet, then delete the group."""
    _until(ctx, lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
        "task network interfaces being released", 300.0)
    ec2.delete_security_group(GroupId=sg)


def _listed(ecs, cluster: str) -> set:
    pages = ecs.get_paginator("list_tasks").paginate(cluster=cluster)
    return {a for p in pages for a in p["taskArns"]}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RunTask client token is idempotent only within its cluster: the same token and request in
    a second cluster starts a separate task there, while a retry in the first returns its task.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ECS_Idempotency.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")

    vpc = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _TAG}],
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available Availability Zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    rtb = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": _TAG}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-tokscope-"), Description="sim2real task egress",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_group_once_free(ctx, ec2, sg, subnet),
                             "InvalidGroup.NotFound"))

    clusters = []
    for _ in range(2):
        name = ctx.unique_name("sim2real-tokscope-")
        ecs.create_cluster(clusterName=name, tags=_ECS_TAG)
        ctx.on_cleanup(_teardown(lambda n=name: ecs.delete_cluster(cluster=n),
                                 "ClusterNotFoundException"))
        clusters.append(name)
    first_cluster, second_cluster = clusters
    family = ctx.unique_name("sim2real-tokscope-")
    td_arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=_ECS_TAG,
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "600"]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    token = ctx.unique_name("sim2real-scope-token-")

    def launch(cluster: str) -> list:
        resp = ecs.run_task(
            cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
            clientToken=token, tags=_ECS_TAG,
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": [subnet], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
        )
        for t in resp.get("tasks", []):
            ctx.on_cleanup(lambda c=cluster, a=t["taskArn"]: _stop(ctx, ecs, c, a))
        assert not resp.get("failures"), f"RunTask in a cluster reported {resp['failures']!r}"
        return [t["taskArn"] for t in resp["tasks"]]

    in_first = launch(first_cluster)
    assert len(in_first) == 1, f"count=1 started {len(in_first)} task(s) in the first cluster"
    in_second = launch(second_cluster)
    assert len(in_second) == 1, f"count=1 started {len(in_second)} task(s) in the second cluster"
    assert in_second != in_first, "the second cluster answered with the first cluster's task"
    retried = launch(first_cluster)
    assert retried == in_first, (
        f"the retry in the first cluster returned a different task ({len(retried)} task(s))"
    )

    first_arn, second_arn = in_first[0], in_second[0]
    second_desc = ecs.describe_tasks(cluster=second_cluster, tasks=[second_arn])["tasks"]
    assert len(second_desc) == 1 and second_desc[0]["clusterArn"].endswith(
        f":cluster/{second_cluster}"), (
        f"the second task does not belong to the second cluster: {len(second_desc)} read back"
    )
    listed_first = _until(ctx, lambda: (lambda s: s if first_arn in s else None)(
        _listed(ecs, first_cluster)), "the first task listing in its cluster")
    listed_second = _until(ctx, lambda: (lambda s: s if second_arn in s else None)(
        _listed(ecs, second_cluster)), "the second task listing in its cluster")
    assert listed_first == {first_arn}, (
        f"the first cluster lists {len(listed_first)} task(s), only its own one was expected"
    )
    assert listed_second == {second_arn}, (
        f"the second cluster lists {len(listed_second)} task(s), only its own one was expected"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
