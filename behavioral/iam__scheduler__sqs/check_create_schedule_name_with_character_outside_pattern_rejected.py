"""create-schedule-name-with-character-outside-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-name-with-character-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["iam", "scheduler", "sqs"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _own_queue(ctx, sqs) -> str:
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-namepat-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _sender_role(ctx, iam, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume, allowed to send only to ``queue_arn``."""
    role = ctx.unique_name("sim2real-behav-namepat-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_swallow_missing(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="send"), "NoSuchEntity"))
    return arn


def _create_once_role_visible(sch, **request):
    """CreateSchedule, retried with backoff only while the new role has not yet propagated."""
    for attempt in range(10):
        try:
            return sch.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "execution role" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))


def _drop_schedule(sch, name: str) -> None:
    """Delete the schedule and poll until GetSchedule no longer finds it."""
    sch.delete_schedule(Name=name)
    for attempt in range(10):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"schedule {name!r} was still readable after its delete")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule refuses a Name holding a character outside [0-9a-zA-Z-_.] and creates
    nothing, while the same Name with a period in that position is accepted and readable.
    """
    sch, iam, sqs = ctx.client("scheduler"), ctx.client("iam"), ctx.client("sqs")
    queue_arn = _own_queue(ctx, sqs)
    role_arn = _sender_role(ctx, iam, queue_arn)
    stem = ctx.unique_name("sim2real-behav-namepat-")
    legal, illegal = f"{stem}.v1", f"{stem}@v1"
    request = {
        "ScheduleExpression": "rate(1 day)",
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "{}"},
    }

    _create_once_role_visible(sch, Name=legal, **request)
    ctx.on_cleanup(_swallow_missing(lambda n=legal: _drop_schedule(sch, n), "ResourceNotFoundException"))
    got = sch.get_schedule(Name=legal)
    assert (got["Name"], got["State"]) == (legal, "DISABLED"), (
        f"GetSchedule for the legal Name returned Name {got['Name']!r}, State {got['State']!r}"
    )

    code, message = _refusal(lambda: sch.create_schedule(Name=illegal, **request))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{illegal}' at 'name' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [0-9a-zA-Z-_.]+",
    )
    assert (code, message) == expected, f"the Name with '@' was refused with {code!r}: {message!r}"

    listed = [
        s["Name"]
        for page in sch.get_paginator("list_schedules").paginate(NamePrefix=stem)
        for s in page["Schedules"]
    ]
    assert listed == [legal], f"ListSchedules under the shared stem returned {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
