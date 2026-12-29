"""run-task-retry-after-stop-returns-the-stopped-original-task."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-retry-after-stop-returns-the-stopped-original-task"
GROUP = "idempotency"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "e21d9648cbc2158506b0f7568656266afcdc76d9cc2d122b4161ac5f3c549f89"
)
_TAG = [{"Key": "sim2real", "Value": "run-task-retry-after-stop"}]
_ECS_TAG = [{"key": "sim2real", "value": "run-task-retry-after-stop"}]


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


def _task_status(ecs, cluster: str, arn: str):
    tasks = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
    return tasks[0] if tasks else None


def _stop_and_release(ctx, ecs, ec2, cluster: str, arn: str, subnet: str) -> None:
    """Stop the task, wait for STOPPED, then for its network interface to leave the subnet."""
    ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _until(ctx, lambda: (_task_status(ecs, cluster, arn) or {}).get("lastStatus") == "STOPPED",
           "task reaching STOPPED in teardown", 300.0)
    _until(ctx, lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
        "the task's network interface being released", 300.0)


def _listed(ecs, cluster: str, status: str) -> set:
    pages = ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus=status)
    return {a for p in pages for a in p["taskArns"]}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RunTask retry with the same client token after its task stopped starts nothing new and
    answers with the original task as it now stands: STOPPED, user-initiated, same definition.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ECS_Idempotency.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")

    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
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
        VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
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
        GroupName=ctx.unique_name("sim2real-rtretry-"), Description="sim2real task egress",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))

    cluster = ctx.unique_name("sim2real-rtretry-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster),
                             "ClusterNotFoundException"))
    family = ctx.unique_name("sim2real-rtretry-")
    td_arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=_ECS_TAG,
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "600"]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td_arn))

    token = ctx.unique_name("sim2real-rt-token-")
    request = dict(
        cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
        clientToken=token, tags=_ECS_TAG,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
    )
    first = ecs.run_task(**request)
    for t in first.get("tasks", []):
        ctx.on_cleanup(lambda a=t["taskArn"]: _stop_and_release(ctx, ecs, ec2, cluster, a, subnet))
    assert not first.get("failures"), f"the first RunTask reported failures: {first['failures']!r}"
    assert len(first["tasks"]) == 1, f"count=1 started {len(first['tasks'])} task(s)"
    task = first["tasks"][0]
    arn = task["taskArn"]
    assert task.get("taskDefinitionArn") == td_arn and task.get("containers"), (
        f"the first RunTask answer lacks the full task description: keys {sorted(task)!r}"
    )

    ecs.stop_task(cluster=cluster, task=arn, reason="sim2real stop before retry")
    stopped = _until(ctx, lambda: (lambda d: d if d and d.get("lastStatus") == "STOPPED" else None)(
        _task_status(ecs, cluster, arn)), "the stopped task reaching STOPPED", 300.0)
    assert stopped.get("stopCode") == "UserInitiated", (
        f"the stopped task carries stopCode {stopped.get('stopCode')!r}, expected 'UserInitiated'"
    )

    retry = ecs.run_task(**request)
    for t in retry.get("tasks", []):
        if t.get("taskArn") != arn:
            ctx.on_cleanup(lambda a=t["taskArn"]: _stop_and_release(ctx, ecs, ec2, cluster, a, subnet))
    assert not retry.get("failures"), f"the retry reported failures: {retry['failures']!r}"
    assert [t.get("taskArn") for t in retry["tasks"]] == [arn], (
        f"the retry answered {len(retry['tasks'])} task(s), not only the original one"
    )
    again = retry["tasks"][0]
    assert (again["lastStatus"], again["desiredStatus"]) == ("STOPPED", "STOPPED"), (
        f"the retry reports lastStatus/desiredStatus {again['lastStatus']!r}/"
        f"{again['desiredStatus']!r}, expected STOPPED/STOPPED"
    )
    assert again.get("taskDefinitionArn") == td_arn, (
        f"the retry's task names definition {again.get('taskDefinitionArn')!r}, not {td_arn!r}"
    )
    assert again.get("stopCode") == "UserInitiated", (
        f"the retry's task carries stopCode {again.get('stopCode')!r}, expected 'UserInitiated'"
    )
    assert again.get("createdAt") == task.get("createdAt"), (
        f"the retry's task was created at {again.get('createdAt')!r}, "
        f"the original at {task.get('createdAt')!r}"
    )

    listed_stopped = _until(ctx, lambda: (lambda s: s if arn in s else None)(
        _listed(ecs, cluster, "STOPPED")), "the stopped task appearing in ListTasks")
    assert listed_stopped == {arn}, (
        f"ListTasks STOPPED holds {len(listed_stopped)} task(s); only the original was expected"
    )
    running = _listed(ecs, cluster, "RUNNING")
    assert running == set(), f"the retry started {len(running)} new task(s) in the cluster"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
