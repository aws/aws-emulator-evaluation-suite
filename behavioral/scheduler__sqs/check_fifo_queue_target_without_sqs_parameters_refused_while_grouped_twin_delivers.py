"""fifo-queue-target-without-sqs-parameters-refused-while-grouped-twin-delivers."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-target-without-sqs-parameters-refused-while-grouped-twin-delivers"
GROUP = "scheduler-fifo-target"
SERVICES = ["iam", "scheduler", "sqs"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_ASSUME_REFUSAL = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _create_with_role_retry(sch, **kwargs) -> dict:
    """CreateSchedule, waiting out only the not-yet-assumable role answer of a fresh IAM role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sch.create_schedule(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err.get("Message") != _ASSUME_REFUSAL or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _first_message(sqs, url: str, budget_s: float) -> dict:
    """The first message that arrives on ``url`` within ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        if got:
            return got[0]
    raise AssertionError(f"no message reached the FIFO queue within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A schedule whose target is a FIFO queue is refused without SqsParameters and never stored,
    while the identical schedule carrying a MessageGroupId delivers its input under that group.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_SqsParameters.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    queue_name = ctx.unique_name("sim2real-xsvc-sched-") + ".fifo"
    queue_url = sqs.create_queue(
        QueueName=queue_name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-sched-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "scheduler-fifo"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="send",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}),
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send"),
                         "NoSuchEntity"))

    group = ctx.unique_name("sim2real-xsvc-sched-grp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": "scheduler-fifo"}])
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    # The lead outlasts the role-propagation retries (up to 110 s of sleeps) before both creates.
    fire_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150))
    expression = f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})"
    payload = json.dumps({"order": ctx.unique_name("ord-")})
    common = {
        "GroupName": group,
        "ScheduleExpression": expression,
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "ActionAfterCompletion": "NONE",
    }

    # The grouped twin goes first: it also waits out the new role becoming assumable.
    grouped = ctx.unique_name("sim2real-xsvc-grouped-")
    _create_with_role_retry(
        sch, Name=grouped, **common,
        Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": payload,
                "SqsParameters": {"MessageGroupId": "billing"}},
    )
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=grouped, GroupName=group),
                         "ResourceNotFoundException"))

    ungrouped = ctx.unique_name("sim2real-xsvc-ungrouped-")
    def _create_ungrouped():
        out = sch.create_schedule(
            Name=ungrouped, **common,
            Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": payload},
        )
        ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=ungrouped, GroupName=group),
                             "ResourceNotFoundException"))
        return out

    got = _refusal(_create_ungrouped)
    assert got == (
        "ValidationException",
        "Parameters not valid due to the following reason: Parameters SqsParameters must be specified.",
    ), f"FIFO target without SqsParameters answered {got!r}"

    missing = _refusal(lambda: sch.get_schedule(Name=ungrouped, GroupName=group))
    assert missing == ("ResourceNotFoundException", f"Schedule {ungrouped} does not exist."), (
        f"the refused schedule should not exist; GetSchedule answered {missing!r}"
    )
    listed = {
        s["Name"]
        for page in sch.get_paginator("list_schedules").paginate(GroupName=group)
        for s in page["Schedules"]
    }
    assert listed == {grouped}, f"the schedule group holds {sorted(listed)!r}, expected only the grouped twin"

    stored = sch.get_schedule(Name=grouped, GroupName=group)["Target"]
    assert stored.get("SqsParameters") == {"MessageGroupId": "billing"}, (
        f"the grouped twin stored SqsParameters {stored.get('SqsParameters')!r}"
    )

    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 45.0))
    msg = _first_message(sqs, queue_url, budget)
    assert msg["Body"] == payload, f"delivered body {msg['Body']!r}, expected the schedule input {payload!r}"
    group_id = msg.get("Attributes", {}).get("MessageGroupId")
    assert group_id == "billing", f"delivered under MessageGroupId {group_id!r}, expected 'billing'"
    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
