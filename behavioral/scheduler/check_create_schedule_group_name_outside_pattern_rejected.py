"""create-schedule-group-name-outside-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-group-name-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _refusal(call):
    """(code, message) the refused ``call`` returns; raises when the call is accepted."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {accepted!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _exists(scheduler, name, group) -> bool:
    try:
        scheduler.get_schedule(Name=name, GroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _create_with_fresh_role(scheduler, **kwargs) -> None:
    """CreateSchedule, retried a bounded number of times while the new role's trust propagates."""
    for attempt in range(8):
        try:
            scheduler.create_schedule(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule refuses a GroupName with characters outside [0-9a-zA-Z-_.] and creates
    nothing, while the identical request naming a group that matches the pattern succeeds.
    """
    scheduler = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    labels = {"sim2real": CHECK}

    queue_name = ctx.unique_name("sim2real-grppat-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=labels)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role_name = ctx.unique_name("sim2real-grppat-r-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send"), "NoSuchEntity"
        )
    )

    group = ctx.unique_name("sim2real-grppat-g-")
    scheduler.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: scheduler.delete_schedule_group(Name=group), "ResourceNotFoundException")
    )

    # DISABLED and dated years ahead, so the schedule never fires.
    request = {
        "ScheduleExpression": "at(2035-01-01T00:00:00)",
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn},
    }

    good = ctx.unique_name("sim2real-grppat-ok-")
    _create_with_fresh_role(scheduler, Name=good, GroupName=group, **request)
    ctx.on_cleanup(
        _teardown(
            lambda: scheduler.delete_schedule(Name=good, GroupName=group),
            "ResourceNotFoundException",
        )
    )
    read = scheduler.get_schedule(Name=good, GroupName=group)
    assert read["GroupName"] == group, f"the control schedule sits in group {read['GroupName']!r}"

    bad_group = f"{group}:x"
    refused = ctx.unique_name("sim2real-grppat-no-")
    code, message = _refusal(
        lambda: scheduler.create_schedule(Name=refused, GroupName=bad_group, **request)
    )
    expected = (
        f"1 validation error detected: Value '{bad_group}' at 'groupName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [0-9a-zA-Z-_.]+"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"GroupName {bad_group!r} gave {(code, message)!r}, expected {('ValidationException', expected)!r}"
    )

    assert not _exists(scheduler, refused, group), "the refused schedule appeared in the valid group"
    listed = [
        s["Name"]
        for page in scheduler.get_paginator("list_schedules").paginate(GroupName=group)
        for s in page["Schedules"]
    ]
    assert listed == [good], f"the valid group lists {listed!r}, expected only the control schedule"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
