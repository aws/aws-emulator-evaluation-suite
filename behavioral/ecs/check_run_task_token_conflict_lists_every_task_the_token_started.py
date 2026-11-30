"""run-task-token-conflict-lists-every-task-the-token-started."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-token-conflict-lists-every-task-the-token-started"
GROUP = "idempotency"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TAG = {"key": "sim2real", "value": "run-task-token-conflict"}
_EC2_TAG = {"Key": "sim2real", "Value": "run-task-token-conflict"}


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


def _retry_dependency(fn, *, attempts: int = 8) -> None:
    """Run ``fn`` until a released ENI stops holding the resource (DependencyViolation)."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _network(ctx, ec2) -> dict:
    """A VPC of the check's own with one public subnet and a security group with no ingress."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [_EC2_TAG]}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available availability zone"

    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    igw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet)))
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ctok-sg-"), Description="sim2real task egress only",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=group)))
    return {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group],
                                    "assignPublicIp": "ENABLED"}}


def _register(ctx, ecs, family: str, seconds: str) -> str:
    arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=[_TAG],
        containerDefinitions=[{"name": "sleeper", "image": _IMAGE, "essential": True,
                               "command": ["sleep", seconds]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=arn))
    return arn


def _stop_all(ecs, cluster: str, started: list[str]) -> None:
    """Stop every task the check started and wait until each one is STOPPED."""
    for arn in started:
        try:
            ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
    if started:
        ecs.get_waiter("tasks_stopped").wait(
            cluster=cluster, tasks=started, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _listed(ecs, cluster: str) -> set[str]:
    pages = ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus="RUNNING")
    return {arn for page in pages for arn in page["taskArns"]}


def _listed_when(ecs, cluster: str, expected: set[str], budget_s: float = 60.0) -> set[str]:
    """ListTasks once it holds every expected task; raises with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _listed(ecs, cluster)
        if expected <= seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTasks never showed {sorted(expected)!r}; last {sorted(seen)!r}")
        time.sleep(2)


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A clientToken reused with a different task definition is refused ConflictException whose
    resourceIds are exactly the tasks the token already started, and no task is added.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    network = _network(ctx, ec2)

    cluster = ctx.unique_name("sim2real-ctok-")
    ecs.create_cluster(clusterName=cluster, tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    first_def = _register(ctx, ecs, ctx.unique_name("sim2real-ctok-a-"), "600")
    second_def = _register(ctx, ecs, ctx.unique_name("sim2real-ctok-b-"), "600")

    started: list[str] = []
    ctx.on_cleanup(lambda: _stop_all(ecs, cluster, started))

    token = str(uuid.uuid4())
    request = dict(cluster=cluster, taskDefinition=first_def, launchType="FARGATE", count=2,
                   networkConfiguration=network, clientToken=token)
    first = ecs.run_task(**request)
    started.extend(t["taskArn"] for t in first["tasks"])
    assert first["failures"] == [], f"the first RunTask reported failures {first['failures']!r}"
    owned = {t["taskArn"] for t in first["tasks"]}
    assert len(owned) == 2, f"RunTask with count 2 started {sorted(owned)!r}"

    replay = ecs.run_task(**request)
    replayed = {t["taskArn"] for t in replay["tasks"]}
    assert replayed == owned, f"the identical replay answered {sorted(replayed)!r}, not {sorted(owned)!r}"

    err = _refusal(lambda: ecs.run_task(**{**request, "taskDefinition": second_def}))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("ConflictException",
                   "The RunTask request could not be processed due to conflicts. The provided "
                   "clientToken is already in use with a different request."), (
        f"reusing the token with another task definition answered {got!r}")
    holders = err.response.get("resourceIds")
    assert isinstance(holders, list) and set(holders) == owned and len(holders) == 2, (
        f"the conflict named resourceIds {holders!r}, expected the 2 tasks the token started")

    seen = _listed_when(ecs, cluster, owned)
    assert seen == owned, f"after the refused RunTask the cluster lists {sorted(seen)!r}"
    described = ecs.describe_tasks(cluster=cluster, tasks=sorted(owned))["tasks"]
    defs = {t["taskDefinitionArn"] for t in described}
    assert defs == {first_def}, f"the token's tasks run task definitions {sorted(defs)!r}"

    fresh = ecs.run_task(**{**request, "taskDefinition": second_def, "count": 1,
                            "clientToken": str(uuid.uuid4())})
    started.extend(t["taskArn"] for t in fresh["tasks"])
    assert fresh["failures"] == [] and len(fresh["tasks"]) == 1, (
        f"the same request under a fresh token answered failures {fresh['failures']!r} "
        f"and {len(fresh['tasks'])} task(s)")
    assert fresh["tasks"][0]["taskDefinitionArn"] == second_def, (
        f"the fresh-token task runs {fresh['tasks'][0]['taskDefinitionArn']!r}")
    newcomer = fresh["tasks"][0]["taskArn"]
    assert newcomer not in owned, "the fresh token answered one of the first token's tasks"
    seen = _listed_when(ecs, cluster, owned | {newcomer})
    assert seen == owned | {newcomer}, f"the cluster lists {sorted(seen)!r} after the fresh token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
