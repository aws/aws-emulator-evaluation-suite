"""propagate-tags-copies-task-definition-tags-only-at-launch."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "propagate-tags-copies-task-definition-tags-only-at-launch"
GROUP = "ecs-target"
SERVICES = ["ecs", "scheduler"]

# Amazon Linux 2023 image index, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1c4790c50f55b2e7b1640de5c0f064f76065d52f81182763b54f968853fc34a3"
)
_LABEL = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found):
    """Run ``undo()`` in cleanup; anything but the resource's own not-found codes is raised."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(entries):
    return {e["key"]: e["value"] for e in entries}


def _cluster_tasks(ecs, cluster):
    """Every task the cluster lists, running or stopped, described with its tags."""
    arns = []
    for status in ("RUNNING", "STOPPED"):
        for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus=status):
            arns.extend(page["taskArns"])
    described = []
    for i in range(0, len(arns), 100):
        described.extend(ecs.describe_tasks(cluster=cluster, tasks=arns[i:i + 100], include=["TAGS"])["tasks"])
    return described


def _stop_all(ecs, cluster):
    """Stop whatever the cluster still runs and wait until every task has stopped."""
    running = []
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus="RUNNING"):
        running.extend(page["taskArns"])
    for arn in running:
        ecs.stop_task(cluster=cluster, task=arn, reason="check cleanup")
    if running:
        ecs.get_waiter("tasks_stopped").wait(
            cluster=cluster, tasks=running[:100], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )


def _await_groups(ecs, cluster, groups, budget):
    """Poll the cluster until every named task group has launched, within ``budget`` seconds."""
    deadline = time.monotonic() + budget
    while True:
        by_group = {}
        for t in _cluster_tasks(ecs, cluster):
            by_group.setdefault(t.get("group"), []).append(t)
        if all(g in by_group for g in groups):
            return by_group
        if time.monotonic() > deadline:
            raise AssertionError(f"groups {sorted(groups)!r} had not all launched within {budget:.0f}s: {sorted(by_group)!r}")
        time.sleep(2)


def _launch_role(ctx, iam, family_arn, task_arns):
    """A role this account's schedules assume to run one task family and tag the tasks it starts."""
    name = ctx.unique_name("sim2real-proptag-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_LABEL]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ecs:RunTask", "Resource": family_arn},
            {"Effect": "Allow", "Action": "ecs:TagResource", "Resource": task_arns},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-and-tag", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-and-tag"), "NoSuchEntity"))
    return arn


def _schedule_when_role_ready(ctx, sch, name, target):
    """A one-time schedule 75 s out; only an IAM-propagation refusal of the new role is retried."""
    pause = 2.0
    for attempt in range(10):
        when = datetime.now(timezone.utc) + timedelta(seconds=75)
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
                FlexibleTimeWindow={"Mode": "OFF"}, Target=target,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
            continue
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
        return


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:negative-delivery", "cap:c3", "cap:c4", "concern:eventing", "concern:data-plane",
    "concern:representation", "dp:api", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """PropagateTags TASK_DEFINITION gives the launched task its task definition's tags beside the
    target's own; a twin without it carries only its own, and a tag added to the definition after
    launch reaches a task launched later but never the task already running.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_EcsParameters.html
    """
    ecs = ctx.client("ecs")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    net = ctx.network()
    token = ctx.unique_name("sim2real-proptag-")

    td_arn = ecs.register_task_definition(
        family=token,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "essential": True,
            "command": ["/bin/sh", "-c", "sleep 420"],
        }],
        tags=[{"key": "sim2real", "value": CHECK}, {"key": "definition-mark", "value": token}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire(arn=td_arn):
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
        if failures:
            raise AssertionError(f"deleting the task definition failed: {failures!r}")

    ctx.on_cleanup(_retire)

    cluster_arn = ecs.create_cluster(
        clusterName=token, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=token), "ClusterNotFoundException"))
    ctx.on_cleanup(lambda: _stop_all(ecs, token))

    task_pattern = cluster_arn.replace(":cluster/", ":task/", 1) + "/*"
    role_arn = _launch_role(ctx, iam, td_arn.rsplit(":", 1)[0] + ":*", task_pattern)
    definition_tags = _tag_map(ecs.list_tags_for_resource(resourceArn=td_arn)["tags"])

    def target(task_group, propagate):
        params = {
            "TaskDefinitionArn": td_arn,
            "TaskCount": 1,
            "LaunchType": "FARGATE",
            "Group": task_group,
            "Tags": [{"launched-by": task_group}],
            "NetworkConfiguration": {"awsvpcConfiguration": {
                "Subnets": [net.subnet_ids[0]],
                "SecurityGroups": [net.security_group_id],
                "AssignPublicIp": "ENABLED",
            }},
        }
        if propagate:
            params["PropagateTags"] = "TASK_DEFINITION"
        return {"Arn": cluster_arn, "RoleArn": role_arn, "EcsParameters": params}

    copied, plain = f"{token}-copy", f"{token}-plain"
    _schedule_when_role_ready(ctx, sch, copied, target(copied, True))
    _schedule_when_role_ready(ctx, sch, plain, target(plain, False))

    budget = min(360.0, (ctx.time_left() or 900.0) - 60.0)
    by_group = _await_groups(ecs, token, [copied, plain], budget)

    assert len(by_group[copied]) == 1 and len(by_group[plain]) == 1, (
        f"task counts per group: { {g: len(v) for g, v in by_group.items()} !r}"
    )
    copy_task, plain_task = by_group[copied][0], by_group[plain][0]
    expected_copy = dict(definition_tags, **{"launched-by": copied})
    got_copy = _tag_map(copy_task.get("tags", []))
    assert got_copy == expected_copy, (
        f"the propagating schedule's task carries {got_copy!r}, expected {expected_copy!r}"
    )
    got_plain = _tag_map(plain_task.get("tags", []))
    assert got_plain == {"launched-by": plain}, (
        f"the non-propagating schedule's task carries {got_plain!r}, expected only its own tag"
    )

    ecs.tag_resource(resourceArn=td_arn, tags=[{"key": "added-after-launch", "value": token}])
    now_on_definition = _tag_map(ecs.list_tags_for_resource(resourceArn=td_arn)["tags"])
    assert now_on_definition.get("added-after-launch") == token, (
        f"the task definition's tags after TagResource are {now_on_definition!r}"
    )

    # Positive control: a schedule created after TagResource launches a task that carries the
    # added tag, so the earlier task is read for the tag only after the later launch has shown it.
    after = f"{token}-after"
    _schedule_when_role_ready(ctx, sch, after, target(after, True))
    budget = min(360.0, (ctx.time_left() or 600.0) - 60.0)
    by_group = _await_groups(ecs, token, [after], budget)
    assert len(by_group[after]) == 1, f"the later schedule launched {len(by_group[after])} tasks"
    expected_after = dict(now_on_definition, **{"launched-by": after})
    got_after = _tag_map(by_group[after][0].get("tags", []))
    assert got_after == expected_after, (
        f"the task launched after TagResource carries {got_after!r}, expected {expected_after!r}"
    )

    later = ecs.describe_tasks(cluster=token, tasks=[copy_task["taskArn"]], include=["TAGS"])["tasks"]
    assert len(later) == 1, f"DescribeTasks returned {len(later)} tasks for the first propagating task"
    later_tags = _tag_map(later[0].get("tags", []))
    assert later_tags == expected_copy, (
        f"after a later launch carried the added tag, the earlier task carries {later_tags!r}, "
        f"expected its launch-time tags {expected_copy!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
