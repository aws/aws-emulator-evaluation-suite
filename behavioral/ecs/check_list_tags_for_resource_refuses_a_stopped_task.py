"""list-tags-for-resource-refuses-a-stopped-task."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-refuses-a-stopped-task"
GROUP = "task-lifecycle"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_LABEL = "stop-task-tag-removal"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_released(fn, *, attempts: int = 8) -> None:
    """Run ``fn``, waiting with backoff while a task ENI still holds the resource."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _awsvpc(ctx, ec2) -> dict:
    """Task networking in a VPC of the check's own: one public subnet, egress-only group."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _LABEL}]}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available availability zone"
    vpc = ec2.create_vpc(CidrBlock="10.94.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _until_released(lambda: ec2.delete_vpc(VpcId=vpc)))
    igw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.94.8.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _until_released(lambda: ec2.delete_subnet(SubnetId=subnet)))
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-stoptag-sg-"), Description="sim2real egress only",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _until_released(lambda: ec2.delete_security_group(GroupId=sg)))
    return {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [sg],
                                    "assignPublicIp": "ENABLED"}}


def _stop_all(ecs, cluster: str, started: list[str]) -> None:
    for arn in started:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup")
    if started:
        ecs.get_waiter("tasks_stopped").wait(
            cluster=cluster, tasks=started, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _tag_map(ecs, arn: str) -> dict:
    return {t["key"]: t["value"] for t in ecs.list_tags_for_resource(resourceArn=arn)["tags"]}


def _poll(read, done, what: str, budget_s: float = 180.0):
    """``read()`` until ``done`` holds for it; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once StopTask has stopped a task, ListTagsForResource refuses it as stopped, though it read
    the task's tags while running; a sibling launched with the same tags still reads them.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_StopTask.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTagsForResource.html
    """
    ecs = ctx.client("ecs")
    network = _awsvpc(ctx, ctx.client("ec2"))

    cluster = ctx.unique_name("sim2real-stoptag-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": _LABEL}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    definition = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-stoptag-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "600"]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[definition]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=definition))

    started: list[str] = []
    ctx.on_cleanup(lambda: _stop_all(ecs, cluster, started))
    wanted = {"sim2real": _LABEL, "batch": "nightly-7", "owner": "ledger-team"}
    launched = ecs.run_task(
        cluster=cluster, taskDefinition=definition, launchType="FARGATE", count=2,
        networkConfiguration=network, tags=[{"key": k, "value": v} for k, v in wanted.items()])
    started.extend(t["taskArn"] for t in launched["tasks"])
    assert launched["failures"] == [] and len(launched["tasks"]) == 2, (
        f"RunTask answered failures {launched['failures']!r} and {len(launched['tasks'])} task(s)")
    stopped_arn, sibling_arn = sorted(started)

    for arn in (stopped_arn, sibling_arn):
        _poll(lambda a=arn: _tag_map(ecs, a), lambda m: m == wanted, "the launch tags on a task")

    reason = "ledger batch cancelled by operator"
    answer = ecs.stop_task(cluster=cluster, task=stopped_arn, reason=reason)["task"]
    assert answer["desiredStatus"] == "STOPPED", f"StopTask answered desiredStatus {answer['desiredStatus']!r}"
    ecs.get_waiter("tasks_stopped").wait(
        cluster=cluster, tasks=[stopped_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    try:
        leftover = _tag_map(ecs, stopped_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"ListTagsForResource still reads the stopped task's tags {leftover!r}")
    assert got == ("InvalidParameterException",
                   "The specified task is stopped. Specify a running task and try again."), (
        f"ListTagsForResource on the stopped task answered {got!r}")
    kept = _tag_map(ecs, sibling_arn)
    assert kept == wanted, f"the running sibling's tags became {kept!r}, expected {wanted!r}"

    final = ecs.describe_tasks(cluster=cluster, tasks=[stopped_arn, sibling_arn], include=["TAGS"])["tasks"]
    by_arn = {t["taskArn"]: t for t in final}
    assert set(by_arn) == {stopped_arn, sibling_arn}, f"DescribeTasks returned {sorted(by_arn)!r}"
    gone = by_arn[stopped_arn]
    assert (gone["lastStatus"], gone.get("stopCode"), gone.get("stoppedReason")) == (
        "STOPPED", "UserInitiated", reason), (
        f"the stopped task reads {gone['lastStatus']!r}, {gone.get('stopCode')!r}, "
        f"{gone.get('stoppedReason')!r}")
    described = {t["key"]: t["value"] for t in by_arn[sibling_arn].get("tags", [])}
    assert described == wanted, f"DescribeTasks shows the sibling's tags as {described!r}"
    assert by_arn[sibling_arn]["desiredStatus"] == "RUNNING", (
        f"the sibling's desiredStatus is {by_arn[sibling_arn]['desiredStatus']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
