"""update-schedule-flexible-window-outside-1-to-1440-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-flexible-window-outside-1-to-1440-rejected"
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
        QueueName=ctx.unique_name("sim2real-behav-ftw-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _sender_role(ctx, iam, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume, allowed to send only to ``queue_arn``."""
    role = ctx.unique_name("sim2real-behav-ftw-r-")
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


def _out_of_range(value: int, bound: str) -> tuple[str, str]:
    return (
        "ValidationException",
        f"1 validation error detected: Value '{value}' at 'flexibleTimeWindow.maximumWindowInMinutes' "
        f"failed to satisfy constraint: Member must have value {bound}",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule accepts a flexible window of 1440 and of 1 minute and refuses 1441 and 0,
    each refusal leaving the window GetSchedule reports at its last accepted value.
    """
    sch, iam, sqs = ctx.client("scheduler"), ctx.client("iam"), ctx.client("sqs")
    # The SDK refuses 0 locally; this client sends it so the service decides.
    unchecked = ctx.client("scheduler", config=Config(parameter_validation=False))
    queue_arn = _own_queue(ctx, sqs)
    role_arn = _sender_role(ctx, iam, queue_arn)
    name = ctx.unique_name("sim2real-behav-ftw-")
    base = {
        "Name": name,
        "ScheduleExpression": "rate(1 day)",
        "State": "DISABLED",
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "{}"},
    }

    def window(minutes: int) -> dict:
        return {**base, "FlexibleTimeWindow": {"Mode": "FLEXIBLE", "MaximumWindowInMinutes": minutes}}

    def held(expected: int) -> int:
        """The window GetSchedule reports, re-read with backoff until it equals ``expected``."""
        for attempt in range(6):
            seen = sch.get_schedule(Name=name)["FlexibleTimeWindow"]["MaximumWindowInMinutes"]
            if seen == expected:
                break
            time.sleep(2 ** attempt)
        return seen

    _create_once_role_visible(sch, **window(30))
    ctx.on_cleanup(_swallow_missing(lambda n=name: _drop_schedule(sch, n), "ResourceNotFoundException"))
    got = held(30)
    assert got == 30, f"the created schedule holds a window of {got!r}, expected 30"

    sch.update_schedule(**window(1440))
    got = held(1440)
    assert got == 1440, f"after updating to 1440 the schedule holds {got!r}"

    code, message = _refusal(lambda: sch.update_schedule(**window(1441)))
    assert (code, message) == _out_of_range(1441, "less than or equal to 1440"), (
        f"a window of 1441 was refused with {code!r}: {message!r}"
    )
    got = held(1440)
    assert got == 1440, f"the refused 1441 update left the window at {got!r}, expected 1440"

    sch.update_schedule(**window(1))
    got = held(1)
    assert got == 1, f"after updating to 1 the schedule holds {got!r}"

    code, message = _refusal(lambda: unchecked.update_schedule(**window(0)))
    assert (code, message) == _out_of_range(0, "greater than or equal to 1"), (
        f"a window of 0 was refused with {code!r}: {message!r}"
    )
    got = held(1)
    assert got == 1, f"the refused 0 update left the window at {got!r}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
