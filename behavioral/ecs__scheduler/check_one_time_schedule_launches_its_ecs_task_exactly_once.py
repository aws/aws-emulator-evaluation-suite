"""one-time-schedule-launches-its-ecs-task-exactly-once."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-time-schedule-launches-its-ecs-task-exactly-once"
GROUP = "ecs-target"
SERVICES = ["ecs", "scheduler"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TAG = {"Key": "sim2real", "Value": CHECK}
_LEAD_S = 75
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


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path", "cap:c3", "cap:c4", "concern:eventing", "concern:data-plane",
    "dp:api", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """A one-time at() schedule with an ECS target launches exactly one task, not before its time,
    while a rate schedule on the same cluster keeps launching tasks over the same window.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    ecs = ctx.client("ecs")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet = net.subnet_ids[0]

    family = ctx.unique_name("sim2real-xsvc-once-")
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

    cluster = ctx.unique_name("sim2real-xsvc-once-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    ctx.on_cleanup(lambda: _drain(ecs, ec2, cluster))

    group = ctx.unique_name("sim2real-xsvc-once-")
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

    once_group, rate_group = "once-" + group[-12:], "rate-" + group[-12:]
    token = ctx.unique_name("t-")
    at = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=_LEAD_S)).replace(microsecond=0)
    _create_schedule(
        sch, Name="once", GroupName=group,
        ScheduleExpression=f"at({at.strftime('%Y-%m-%dT%H:%M:%S')})",
        FlexibleTimeWindow={"Mode": "OFF"}, ActionAfterCompletion="NONE",
        Target=target(once_group, token),
    )
    _create_schedule(
        sch, Name="every-minute", GroupName=group, ScheduleExpression="rate(1 minute)",
        FlexibleTimeWindow={"Mode": "OFF"}, Target=target(rate_group, token),
    )

    budget = min(420.0, (ctx.time_left() or 900.0) - 300.0)
    first = _wait_for(
        lambda: _in_group(_tasks(ecs, cluster), once_group), "the one-time schedule's launch", budget
    )[0]
    assert first["createdAt"] >= at - dt.timedelta(seconds=_SKEW_S), (
        f"the one-time task was created at {first['createdAt'].isoformat()}, before its at() time "
        f"{at.isoformat()}"
    )
    assert first["taskDefinitionArn"] == td_arn and first["launchType"] == "FARGATE", (
        f"the launched task ran {first['taskDefinitionArn']!r} as {first.get('launchType')!r}"
    )
    assert {"key": "run-token", "value": token} in first.get("tags", []), (
        f"the schedule's EcsParameters tag is missing from the task: {first.get('tags')!r}"
    )

    # The control: the rate schedule launches two more tasks after the one-time launch.
    _wait_for(
        lambda: len([t for t in _in_group(_tasks(ecs, cluster), rate_group)
                     if t["createdAt"] > first["createdAt"]]) >= 2,
        "two rate-schedule launches after the one-time launch", budget,
    )
    done = _wait_for(
        lambda: [t for t in _in_group(_tasks(ecs, cluster), once_group)
                 if t["lastStatus"] == "STOPPED"],
        "the one-time task stopping", budget,
    )
    once_tasks = _in_group(_tasks(ecs, cluster), once_group)
    assert [t["taskArn"] for t in once_tasks] == [first["taskArn"]], (
        f"the one-time schedule launched {len(once_tasks)} task(s), expected exactly 1"
    )
    exit_codes = [c.get("exitCode") for c in done[0]["containers"]]
    assert exit_codes == [0], f"the one-time task's container exit codes were {exit_codes!r}"

    sch.delete_schedule(Name="every-minute", GroupName=group)
    _assert_schedule_gone(sch, "every-minute", group)
    _delete_group(sch, group)
    _drain(ecs, ec2, cluster)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
