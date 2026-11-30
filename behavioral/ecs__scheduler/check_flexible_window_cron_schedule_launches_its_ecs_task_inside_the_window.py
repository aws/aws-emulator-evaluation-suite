"""flexible-window-cron-schedule-launches-its-ecs-task-inside-the-window."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flexible-window-cron-schedule-launches-its-ecs-task-inside-the-window"
GROUP = "ecs-target"
SERVICES = ["ecs", "scheduler"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TAG = {"Key": "sim2real", "Value": CHECK}
_WINDOW_MIN = 1
_SKEW_S = 10


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, what, budget_s):
    """Poll ``probe()`` until it returns something truthy; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(2)


def _tasks(ecs, cluster):
    """Every task the cluster still reports, running or stopped, with its tags."""
    arns = []
    for status in ("RUNNING", "STOPPED"):
        for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus=status):
            arns.extend(page["taskArns"])
    found = []
    while arns:
        batch, arns = arns[:100], arns[100:]
        found.extend(ecs.describe_tasks(cluster=cluster, tasks=batch, include=["TAGS"])["tasks"])
    return found


def _in_group(tasks, group):
    return [t for t in tasks if t.get("group") == group]


def _drain(ecs, ec2, cluster):
    """Stop what still runs in the cluster and wait until every task and its ENI is gone."""
    deadline = time.monotonic() + 240
    quiet = 0
    enis = set()
    while quiet < 3:
        try:
            tasks = _tasks(ecs, cluster)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundException":
                return
            raise
        live = [t for t in tasks if t["lastStatus"] != "STOPPED"]
        for t in tasks:
            for att in t.get("attachments", []):
                for d in att.get("details", []):
                    if d["name"] == "networkInterfaceId":
                        enis.add(d["value"])
        for t in live:
            if t["desiredStatus"] != "STOPPED":
                ecs.stop_task(cluster=cluster, task=t["taskArn"], reason="check teardown")
        quiet = 0 if live else quiet + 1
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} task(s) still not stopped at teardown")
        time.sleep(2)
    while enis:
        left = ec2.describe_network_interfaces(
            Filters=[{"Name": "network-interface-id", "Values": sorted(enis)}]
        )["NetworkInterfaces"]
        if not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} task network interface(s) still present")
        time.sleep(2)


def _delete_group(sch, name):
    """Delete a schedule group and wait until it reads as gone."""
    sch.delete_schedule_group(Name=name)
    deadline = time.monotonic() + 120
    while True:
        try:
            sch.get_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("schedule group still present 120s after its delete")
        time.sleep(2)


def _assert_schedule_gone(sch, name, group):
    """A deleted schedule reads back as ResourceNotFoundException."""
    try:
        sch.get_schedule(Name=name, GroupName=group)
    except ClientError as exc:
        err = exc.response["Error"]
        want = ("ResourceNotFoundException", f"Schedule {name} does not exist.")
        got = (err["Code"], err.get("Message"))
        assert got == want, f"get_schedule after delete raised {got!r}, expected {want!r}"
        return
    raise AssertionError(f"schedule {name!r} still reads back after its delete")


def _next_even_minute(at):
    """The first cron(0/2 * * * ? *) occurrence at or after ``at``."""
    floor = at.replace(second=0, microsecond=0)
    if floor < at:
        floor += dt.timedelta(minutes=1)
    return floor + dt.timedelta(minutes=floor.minute % 2)


def _create_schedule(sch, **kwargs):
    """CreateSchedule, retried while a just-created execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return sch.create_schedule(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _execution_role(ctx, iam, family_arn):
    """A role Scheduler assumes that may run revisions of one task family and tag what it runs."""
    name = ctx.unique_name("sim2real-xsvc-sched-ecs-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": family_arn},
            {
                "Effect": "Allow",
                "Action": "ecs:TagResource",
                "Resource": "*",
                "Condition": {"StringEquals": {"ecs:CreateAction": "RunTask"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-task", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-task"), "NoSuchEntity")
    )
    return arn


# timing:real-time — schedule: 240 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-schedule-flexible-time-windows.html
@tags(
    "axis:happy-path", "cap:c3", "cap:c4", "concern:eventing", "concern:data-plane",
    "dp:api", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """A cron() schedule every two minutes with a one-minute FLEXIBLE window and a StartDate between
    occurrences launches its first ECS task inside the window of the first occurrence after it.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-schedule-flexible-time-windows.html
    """
    ecs = ctx.client("ecs")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet = net.subnet_ids[0]

    family = ctx.unique_name("sim2real-xsvc-flex-")
    td_arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "main", "image": _IMAGE, "essential": True,
            "command": ["/bin/sh", "-c", "exit 0"],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire_definition(arn=td_arn):
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
        if failures:
            raise AssertionError(f"task definition delete failed: {failures!r}")

    ctx.on_cleanup(_retire_definition)
    role_arn = _execution_role(ctx, iam, td_arn.rsplit(":", 1)[0] + ":*")

    cluster = ctx.unique_name("sim2real-xsvc-flex-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    ctx.on_cleanup(lambda: _drain(ecs, ec2, cluster))

    group = ctx.unique_name("sim2real-xsvc-flex-")
    sch.create_schedule_group(Name=group, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: _delete_group(sch, group), "ResourceNotFoundException"))

    def target(task_group, token):
        return {
            "Arn": cluster_arn,
            "RoleArn": role_arn,
            "EcsParameters": {
                "TaskDefinitionArn": td_arn,
                "TaskCount": 1,
                "LaunchType": "FARGATE",
                "Group": task_group,
                "Tags": [{"run-token": token}],
                "NetworkConfiguration": {"awsvpcConfiguration": {
                    "Subnets": [subnet],
                    "SecurityGroups": [net.security_group_id],
                    "AssignPublicIp": "ENABLED",
                }},
            },
        }


    task_group = "flex-" + group[-12:]
    token = ctx.unique_name("t-")
    # An occurrence falls at least 30 s from now and well before StartDate, so a launch that
    # ignored StartDate would land a full window before it; StartDate then precedes the next one.
    skipped = _next_even_minute(dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=30))
    start = skipped + dt.timedelta(seconds=100)
    occurrence = _next_even_minute(start)
    window = {"Mode": "FLEXIBLE", "MaximumWindowInMinutes": _WINDOW_MIN}
    _create_schedule(
        sch, Name="every-two-minutes", GroupName=group, ScheduleExpression="cron(0/2 * * * ? *)",
        StartDate=start, FlexibleTimeWindow=window, Target=target(task_group, token),
    )
    stored = sch.get_schedule(Name="every-two-minutes", GroupName=group)["FlexibleTimeWindow"]
    assert stored == window, f"the schedule stored its window as {stored!r}, expected {window!r}"

    budget = min(420.0, (ctx.time_left() or 900.0) - 180.0)
    first = _wait_for(
        lambda: _in_group(_tasks(ecs, cluster), task_group), "the flexible schedule's launch", budget
    )[0]
    sch.delete_schedule(Name="every-two-minutes", GroupName=group)
    _assert_schedule_gone(sch, "every-two-minutes", group)

    created = first["createdAt"].astimezone(dt.timezone.utc)
    assert created >= start - dt.timedelta(seconds=_SKEW_S), (
        f"the task was created at {created.isoformat()}, before the StartDate {start.isoformat()}"
    )
    offset_s = (created - occurrence).total_seconds()
    assert -_SKEW_S <= offset_s <= _WINDOW_MIN * 60 + _SKEW_S, (
        f"the task was created {offset_s:.0f}s from the first occurrence after the StartDate "
        f"({occurrence.isoformat()}), outside its {_WINDOW_MIN}-minute flexible window"
    )
    assert {"key": "run-token", "value": token} in first.get("tags", []), (
        f"the schedule's EcsParameters tag is missing from the task: {first.get('tags')!r}"
    )
    done = _wait_for(
        lambda: [t for t in _in_group(_tasks(ecs, cluster), task_group)
                 if t["taskArn"] == first["taskArn"] and t["lastStatus"] == "STOPPED"],
        "the flexible-window task stopping", budget,
    )[0]
    codes = [c.get("exitCode") for c in done["containers"]]
    assert codes == [0], f"the flexible-window task's container exit codes were {codes!r}"
    launched = _in_group(_tasks(ecs, cluster), task_group)
    assert len(launched) == 1, (
        f"the deleted flexible schedule left {len(launched)} task(s), expected its single launch"
    )

    _delete_group(sch, group)
    _drain(ecs, ec2, cluster)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
