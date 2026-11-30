"""stop-task-malformed-identifier-and-overlong-reason-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-task-malformed-identifier-and-overlong-reason-rejected"
GROUP = "task-lifecycle"
SERVICES = ["ecs", "ec2"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_REASON_LIMIT = 1024
_RUNNING_BUDGET_S = 300.0
_STOP_BUDGET_S = 180.0
_NET_RETRY_BUDGET_S = 240.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected StopTask to be refused, but it was accepted: {result!r}")


def _retry_dependency(fn, budget_s: float) -> None:
    """Run a network delete, backing off while a released interface still holds it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _until_status(ecs, cluster: str, task_arn: str, want: str, budget_s: float) -> dict:
    """Poll DescribeTasks until the task's lastStatus is ``want`` (or STOPPED) and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] in (want, "STOPPED"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(
                f"task did not reach {want} within {budget_s}s; last status {task['lastStatus']!r}"
            )
        time.sleep(2)


def _stop_and_wait(ecs, cluster: str, task_arn: str) -> None:
    try:
        ecs.stop_task(cluster=cluster, task=task_arn, reason="cleanup")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterException":
            raise
    _until_status(ecs, cluster, task_arn, "STOPPED", _STOP_BUDGET_S)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """StopTask refuses a malformed task identifier and a reason over 1024 characters with
    InvalidParameterException, leaving the running task untouched; the well-formed id with a
    1024-character reason stops it and the reason is recorded verbatim.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_StopTask.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-st-")
    ec2_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    ecs_tags = [{"key": "sim2real", "value": CHECK}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available availability zone"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_tags}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id), _NET_RETRY_BUDGET_S),
                  "InvalidVpcID.NotFound")
    )
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": ec2_tags}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                  "InvalidInternetGatewayID.NotFound")
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: _retry_dependency(
                lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
                _NET_RETRY_BUDGET_S,
            ),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )
    route_table = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=route_table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.83.8.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id), _NET_RETRY_BUDGET_S),
            "InvalidSubnetID.NotFound",
        )
    )

    ecs.create_cluster(clusterName=name, tags=ecs_tags)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=name,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        containerDefinitions=[
            {"name": "sleeper", "image": _IMAGE, "essential": True, "command": ["sleep", "600"]}
        ],
        tags=ecs_tags,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(
        _teardown(lambda: (ecs.deregister_task_definition(taskDefinition=td_arn),
                           ecs.delete_task_definitions(taskDefinitions=[td_arn])),
                  "ClientException")
    )

    started = ecs.run_task(
        cluster=name,
        taskDefinition=td_arn,
        launchType="FARGATE",
        platformVersion="1.4.0",
        networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet_id], "assignPublicIp": "ENABLED"}},
        tags=ecs_tags,
    )
    assert started["failures"] == [], f"RunTask reported {started['failures']!r}"
    task_arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_and_wait(ecs, name, task_arn))
    shape = rf"arn:aws:ecs:{re.escape(ctx.region)}:{ctx.account}:task/{re.escape(name)}/([0-9a-f]{{32}})"
    matched = re.fullmatch(shape, task_arn)
    assert matched, (
        "RunTask returned a task ARN that is not arn:aws:ecs:<region>:<account>:task/<cluster>/<32 hex>"
    )
    task_id = matched.group(1)

    running = _until_status(ecs, name, task_arn, "RUNNING", _RUNNING_BUDGET_S)
    assert running["lastStatus"] == "RUNNING", (
        f"the sleeping task stopped before it ran: {running.get('stoppedReason')!r}"
    )

    cluster_arn = running["clusterArn"]
    prefix = cluster_arn.split(":cluster/")[0]
    malformed = {
        "a 31-character id": (task_id[:31], "taskId length should be one of [32,36]"),
        "an ARN ending in a separator": (
            f"{prefix}:task/{name}/",
            "Invalid identifier: ARN ends with a separator",
        ),
        "an ARN of another service": (
            f"arn:aws:sqs:{ctx.region}:{ctx.account}:task/{name}/{task_id}",
            "Invalid service in ARN",
        ),
    }
    for label, (ident, message) in malformed.items():
        got = _refusal(lambda ident=ident: ecs.stop_task(cluster=name, task=ident, reason="malformed"))
        assert got == ("InvalidParameterException", message), (
            f"StopTask with {label} answered {got!r}"
        )

    over = "x" * (_REASON_LIMIT + 1)
    got = _refusal(lambda: ecs.stop_task(cluster=name, task=task_arn, reason=over))
    assert got == ("InvalidParameterException", f"reason longer than {_REASON_LIMIT}."), (
        f"StopTask with a {len(over)}-character reason answered {got!r}"
    )

    after = ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0]
    assert (after["desiredStatus"], after["lastStatus"]) == ("RUNNING", "RUNNING"), (
        f"refused StopTask calls changed the task to desired={after['desiredStatus']!r} "
        f"last={after['lastStatus']!r}"
    )

    reason = "".join(chr(ord("a") + i % 26) for i in range(_REASON_LIMIT))
    stopping = ecs.stop_task(cluster=name, task=task_id, reason=reason)["task"]
    assert stopping["taskArn"] == task_arn, "StopTask by bare id answered for a different task"
    assert stopping["desiredStatus"] == "STOPPED", (
        f"StopTask left desiredStatus {stopping['desiredStatus']!r}"
    )

    final = _until_status(ecs, name, task_arn, "STOPPED", _STOP_BUDGET_S)
    assert final["stopCode"] == "UserInitiated", f"the stopped task carries stopCode {final['stopCode']!r}"
    assert final["stoppedReason"] == reason, (
        f"the recorded stoppedReason is {len(final['stoppedReason'])} characters and differs from the "
        f"{len(reason)}-character reason sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
