"""standard-queue-target-with-message-group-refused-while-plain-twin-delivers."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-target-with-message-group-refused-while-plain-twin-delivers"
GROUP = "scheduler-standard-queue-target"
SERVICES = ["iam", "scheduler", "sqs"]

_ROLE_NOT_READY = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _schedule(sch, **kwargs) -> None:
    """CreateSchedule, retrying only while the fresh role is not yet assumable by Scheduler."""
    pause = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationException" or err.get("Message") != _ROLE_NOT_READY:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _await(sqs, url: str, budget_s: float) -> dict:
    """The first message on ``url`` within ``budget_s`` seconds, with its system attributes."""
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        if msgs:
            return msgs[0]
    raise AssertionError(f"the standard queue received nothing within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A schedule naming a MessageGroupId for a standard queue target is refused and never stored,
    while the identical schedule without SqsParameters delivers its input to that queue.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_SqsParameters.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-std-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-std-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "scheduler-standard-queue"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="deliver",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arn}]}),
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"),
                         "NoSuchEntity"))

    group = ctx.unique_name("sim2real-xsvc-std-grp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": "scheduler-standard-queue"}])
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    # The lead outlasts the role-propagation retries (up to 110 s of sleeps) before both creates.
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150)
    body = json.dumps({"job": ctx.unique_name("nightly-")})
    shape = {
        "GroupName": group,
        "ScheduleExpression": f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "ActionAfterCompletion": "NONE",
    }

    # The plain twin goes first: it also waits out the new role becoming assumable.
    plain = ctx.unique_name("sim2real-xsvc-plain-")
    _schedule(sch, Name=plain, **shape, Target={"Arn": arn, "RoleArn": role_arn, "Input": body})
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=plain, GroupName=group),
                         "ResourceNotFoundException"))

    grouped = ctx.unique_name("sim2real-xsvc-grouped-")

    def _create_grouped():
        out = sch.create_schedule(
            Name=grouped, **shape,
            Target={"Arn": arn, "RoleArn": role_arn, "Input": body,
                    "SqsParameters": {"MessageGroupId": "tenant-a"}},
        )
        ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=grouped, GroupName=group),
                             "ResourceNotFoundException"))
        return out

    got = _refused(_create_grouped)
    assert got == ("ValidationException", "Parameters MessageGroupId not valid for the target."), (
        f"SqsParameters on a standard queue target answered {got!r}"
    )
    absent = _refused(lambda: sch.get_schedule(Name=grouped, GroupName=group))
    assert absent == ("ResourceNotFoundException", f"Schedule {grouped} does not exist."), (
        f"the refused schedule should not exist; GetSchedule answered {absent!r}"
    )
    names = {
        s["Name"]
        for page in sch.get_paginator("list_schedules").paginate(GroupName=group)
        for s in page["Schedules"]
    }
    assert names == {plain}, f"the schedule group holds {sorted(names)!r}, expected only the plain twin"

    left = ctx.time_left()
    msg = _await(sqs, url, 240.0 if left is None else max(30.0, min(240.0, left - 45.0)))
    assert msg["Body"] == body, f"delivered body {msg['Body']!r}, expected the schedule input"
    group_id = msg.get("Attributes", {}).get("MessageGroupId")
    assert group_id is None, f"the plain twin's message carries MessageGroupId {group_id!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
