"""cron-schedule-launches-a-new-ecs-task-each-minute-after-its-start-date."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-schedule-launches-a-new-ecs-task-each-minute-after-its-start-date"
GROUP = "ecs-target"
SERVICES = ["ecs", "scheduler"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TAG = {"Key": "sim2real", "Value": CHECK}
_SKEW_S = 10
_LEAD_S = 150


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


def _minute(stamp):
    """The UTC minute a timestamp falls in."""
    return stamp.astimezone(dt.timezone.utc).replace(second=0, microsecond=0)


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


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path", "cap:c3", "cap:c4", "concern:eventing", "concern:data-plane",
    "dp:api", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """A recurring cron() schedule with an ECS target launches one task in each consecutive minute,
    the first not before its StartDate, each carrying the schedule's task group and tags.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    ecs = ctx.client("ecs")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet = net.subnet_ids[0]

    family = ctx.unique_name("sim2real-xsvc-cron-")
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

    cluster = ctx.unique_name("sim2real-xsvc-cron-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    ctx.on_cleanup(lambda: _drain(ecs, ec2, cluster))

    group = ctx.unique_name("sim2real-xsvc-cron-")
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


    task_group = "cron-" + group[-12:]
    token = ctx.unique_name("t-")
    start = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=_LEAD_S)).replace(microsecond=0)
    _create_schedule(
        sch, Name="every-minute", GroupName=group, ScheduleExpression="cron(* * * * ? *)",
        StartDate=start, FlexibleTimeWindow={"Mode": "OFF"}, Target=target(task_group, token),
    )

    budget = min(420.0, (ctx.time_left() or 900.0) - 300.0)
    _wait_for(
        lambda: len(_in_group(_tasks(ecs, cluster), task_group)) >= 2,
        "two launches by the cron schedule", budget,
    )
    sch.delete_schedule(Name="every-minute", GroupName=group)
    _assert_schedule_gone(sch, "every-minute", group)

    launched = _wait_for(
        lambda: (lambda ts: ts if all(t["lastStatus"] == "STOPPED" for t in ts) else None)(
            _in_group(_tasks(ecs, cluster), task_group)
        ),
        "the cron-launched tasks stopping", budget,
    )
    arns = {t["taskArn"] for t in launched}
    assert len(arns) == len(launched) >= 2, (
        f"expected at least 2 distinct cron launches, got {len(launched)} task(s), {len(arns)} distinct"
    )
    created = sorted(t["createdAt"] for t in launched)
    assert created[0] >= start - dt.timedelta(seconds=_SKEW_S), (
        f"the first cron launch was created at {created[0].isoformat()}, before the StartDate "
        f"{start.isoformat()}"
    )
    minutes = [_minute(c) for c in created]
    steps = [(b - a).total_seconds() for a, b in zip(minutes, minutes[1:])]
    assert all(step == 60 for step in steps), (
        f"cron launches fell in minutes {[m.isoformat() for m in minutes]!r}, expected one task "
        "in each consecutive minute"
    )
    for t in launched:
        assert t["taskDefinitionArn"] == td_arn and t["launchType"] == "FARGATE", (
            f"a cron launch ran {t['taskDefinitionArn']!r} as {t.get('launchType')!r}"
        )
        assert {"key": "run-token", "value": token} in t.get("tags", []), (
            f"a cron launch is missing the schedule's EcsParameters tag: {t.get('tags')!r}"
        )
        codes = [c.get("exitCode") for c in t["containers"]]
        assert codes == [0], f"a cron-launched task's container exit codes were {codes!r}"

    _delete_group(sch, group)
    _drain(ecs, ec2, cluster)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
