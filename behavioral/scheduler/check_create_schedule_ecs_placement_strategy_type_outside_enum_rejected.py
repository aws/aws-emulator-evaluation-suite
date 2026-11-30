"""create-schedule-ecs-placement-strategy-type-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-placement-strategy-type-outside-enum-rejected"
GROUP = "input-validation"
SERVICES = ["scheduler"]

_ASSUME_REFUSAL = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _quiet(undo, *gone: str):
    """Cleanup running ``undo``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _drop_group(sch, group: str) -> None:
    """Delete the schedule group and poll until it is gone, so the role outlives it."""
    sch.delete_schedule_group(Name=group)
    for attempt in range(12):
        try:
            sch.get_schedule_group(Name=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"schedule group {group!r} still present after its delete")


def _create_with_role_retry(sch, **kwargs) -> None:
    """CreateSchedule, retried while a new role's trust policy is not yet visible to Scheduler."""
    for attempt in range(10):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Message"] != _ASSUME_REFUSAL or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A placement strategy type outside binpack, random and spread, including a differently cased
    one, is refused by the enum constraint before any target check; each listed type passes it.
    """
    sch = ctx.client("scheduler", config=Config(parameter_validation=False))
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group = ctx.unique_name("sim2real-placement-")
    queue_url = sqs.create_queue(QueueName=group, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_quiet(lambda: sqs.delete_queue(QueueUrl=queue_url),
                          "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=group, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=group), "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=group, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=group, PolicyName="send"),
                          "NoSuchEntity"))

    sch.create_schedule_group(Name=group, Tags=tag)
    ctx.on_cleanup(_quiet(lambda: _drop_group(sch, group), "ResourceNotFoundException"))

    expression = "at(2030-06-01T00:00:00)"
    task_def = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{group}:1"

    def create(name: str, ecs: dict):
        target = {"Arn": queue_arn, "RoleArn": role_arn,
                  "EcsParameters": {"TaskDefinitionArn": task_def, **ecs}}
        return lambda: sch.create_schedule(
            Name=name, GroupName=group, ScheduleExpression=expression, State="DISABLED",
            Target=target, FlexibleTimeWindow={"Mode": "OFF"})

    kept = "queue-only"
    _create_with_role_retry(
        sch, Name=kept, GroupName=group, ScheduleExpression=expression, State="DISABLED",
        Target={"Arn": queue_arn, "RoleArn": role_arn}, FlexibleTimeWindow={"Mode": "OFF"})
    ctx.on_cleanup(_quiet(lambda: sch.delete_schedule(Name=kept, GroupName=group),
                          "ResourceNotFoundException"))
    stored = sch.get_schedule(Name=kept, GroupName=group)["Target"]
    assert stored["Arn"] == queue_arn and "EcsParameters" not in stored, (
        f"the queue-only schedule stored target keys {sorted(stored)!r}")

    # A legal value passes field validation and reaches the target-kind check, which an SQS
    # target fails; a value past the constraint is refused by the field check first.
    unsupported = ("ValidationException", "Parameters EcsParameters not supported for the target.")

    for kind in ("binpack", "random", "spread"):
        got = _refusal(create(f"legal-{kind}", {"PlacementStrategy": [{"type": kind}]}))
        assert got == unsupported, f"placement strategy type {kind!r} was refused with {got!r}"

    for label, kind in (("unknown", "least"), ("cased", "Spread")):
        got = _refusal(create(label, {"PlacementStrategy": [{"type": kind}]}))
        assert got == ("ValidationException",
                       f"1 validation error detected: Value '{kind}' at "
                       "'target.ecsParameters.placementStrategy.1.member.type' failed to satisfy "
                       "constraint: Member must satisfy enum value set: [binpack, random, spread]"), (
            f"placement strategy type {kind!r} was refused with {got!r}")

    for name in ("legal-binpack", "legal-random", "legal-spread", "unknown", "cased"):
        got = _refusal(lambda n=name: sch.get_schedule(Name=n, GroupName=group))
        assert got == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
            f"reading the refused schedule {name!r} gave {got!r}")

    pages = sch.get_paginator("list_schedules").paginate(GroupName=group)
    names = sorted(s["Name"] for page in pages for s in page["Schedules"])
    assert names == [kept], f"the group lists schedules {names!r}, expected only {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
