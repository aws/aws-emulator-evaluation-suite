"""create-schedule-group-name-over-64-chars-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-group-name-over-64-chars-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_group(sch, name: str) -> None:
    """Delete a schedule group and poll until GetScheduleGroup no longer finds it."""
    sch.delete_schedule_group(Name=name)
    for _ in range(30):
        try:
            sch.get_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule group {name!r} still present after deletion")


def _target(ctx, sqs, iam) -> dict:
    """The check's own queue and a role Scheduler can assume to send to it, as a schedule Target."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sched-gname-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-sched-gname-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="queue-send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="queue-send"), "NoSuchEntity")
    )
    return {"Arn": arn, "RoleArn": role_arn, "Input": "group-name-probe"}


def _until_role_usable(call):
    """Retry ``call`` while Scheduler still refuses a freshly created role; at most 8 attempts."""
    pause = 2.0
    for attempt in range(1, 9):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 8 or err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("role retry exhausted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule places a schedule in a group whose name is exactly 64 characters, and refuses
    a 65-character GroupName with a length constraint error, leaving the 64-character group unchanged.
    """
    sch = ctx.client("scheduler")
    target = _target(ctx, ctx.client("sqs"), ctx.client("iam"))

    group = ctx.unique_name("sim2real-sched-gname-").ljust(64, "g")
    assert len(group) == 64, f"group name is {len(group)} characters, expected 64"
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _delete_group(sch, group), "ResourceNotFoundException"))

    later = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=21)
    body = {
        "ScheduleExpression": f"at({later:%Y-%m-%dT%H:%M:%S})",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "State": "DISABLED",
        "Target": target,
    }

    kept = ctx.unique_name("sim2real-sched-gname-in-")
    _until_role_usable(lambda: sch.create_schedule(Name=kept, GroupName=group, **body))
    ctx.on_cleanup(
        _teardown(
            lambda: sch.delete_schedule(Name=kept, GroupName=group), "ResourceNotFoundException"
        )
    )
    read = sch.get_schedule(Name=kept, GroupName=group)
    assert read["GroupName"] == group, (
        f"GetSchedule reports a GroupName of {len(read['GroupName'])} characters, not the 64-character group"
    )

    too_long = group + "x"
    refused = ctx.unique_name("sim2real-sched-gname-out-")
    try:
        accepted = sch.create_schedule(Name=refused, GroupName=too_long, **body)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(
            _teardown(
                lambda: sch.delete_schedule(Name=refused, GroupName=too_long),
                "ResourceNotFoundException",
            )
        )
        raise AssertionError(f"a 65-character GroupName was accepted: {accepted!r}")
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'groupName' failed to satisfy "
        "constraint: Member must have length less than or equal to 64",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    names: list = []
    for _ in range(15):  # a listing may show a new schedule late; poll until it converges
        pages = sch.get_paginator("list_schedules").paginate(GroupName=group)
        names = sorted(s["Name"] for page in pages for s in page["Schedules"])
        if names == [kept]:
            break
        time.sleep(2)
    assert names == [kept], f"the 64-character group holds {names!r}, expected only the control schedule"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
