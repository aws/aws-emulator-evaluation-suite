"""universal-target-unparseable-json-input-rejected-while-parseable-twin-sends."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-target-unparseable-json-input-rejected-while-parseable-twin-sends"
GROUP = "universal-target"
SERVICES = ["scheduler", "sqs"]

_SEND_ARN = "arn:aws:scheduler:::aws-sdk:sqs:sendMessage"
_LABEL = {"Key": "sim2real", "Value": CHECK}
_BAD_JSON = "Invalid RequestJson provided. Reason The request json provided is invalid."


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; it returns quietly only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _sender_role(ctx, iam, queue_arn):
    """A role only this account's schedules may assume, allowed to send to one queue."""
    name = ctx.unique_name("sim2real-utjson-")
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
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-one-queue", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-one-queue"), "NoSuchEntity"
    ))
    return arn


def _fire_at(lead_s):
    when = datetime.now(timezone.utc) + timedelta(seconds=lead_s)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _create_when_role_ready(ctx, sch, name, target):
    """Create a one-time schedule; only an IAM-propagation refusal of the new role is retried."""
    delay = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=_fire_at(75), FlexibleTimeWindow={"Mode": "OFF"},
                Target=target,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
            continue
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
        return


def _own_schedules(sch, prefix):
    names = set()
    for page in sch.get_paginator("list_schedules").paginate(NamePrefix=prefix):
        names.update(s["Name"] for s in page["Schedules"])
    return names


def _first_body(sqs, url, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10).get("Messages", [])
        if msgs:
            return [m["Body"] for m in msgs]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message reached the queue within {budget_s:.0f}s")


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
    "plane:control", "plane:data", "dp:api", "timing:real-time",
)
def run(ctx) -> None:
    """A universal target's Input must parse as JSON: a truncated request document is refused at
    CreateSchedule and no schedule exists, while the parseable twin is accepted and sends its body.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    queue = ctx.unique_name("sim2real-utjson-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _sender_role(ctx, iam, queue_arn)

    prefix = ctx.unique_name("sim2real-utjson-")
    good_name, bad_name = f"{prefix}-ok", f"{prefix}-cut"
    body = f"universal-json-{prefix}"
    request = json.dumps({"QueueUrl": url, "MessageBody": body})

    _create_when_role_ready(ctx, sch, good_name, {"Arn": _SEND_ARN, "RoleArn": role_arn, "Input": request})
    stored = sch.get_schedule(Name=good_name)["Target"]
    assert stored["Arn"] == _SEND_ARN and stored["Input"] == request, (
        f"the accepted universal target reads back as Arn={stored.get('Arn')!r}, "
        f"Input={stored.get('Input')!r}"
    )

    # The same request document missing its closing brace.
    truncated = request[:-1]
    # Registered first, so a target that wrongly accepts the request leaves nothing behind.
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=bad_name), "ResourceNotFoundException"))
    got = _refusal(lambda: sch.create_schedule(
        Name=bad_name, ScheduleExpression=_fire_at(75), FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": _SEND_ARN, "RoleArn": role_arn, "Input": truncated},
    ))
    assert got == ("ValidationException", _BAD_JSON), (
        f"CreateSchedule with an unparseable universal Input answered {got!r}"
    )

    listed = _own_schedules(sch, prefix)
    assert listed == {good_name}, f"schedules under the run's prefix are {sorted(listed)!r}"

    budget = min(300.0, (ctx.time_left() or 600.0) - 90.0)
    bodies = _first_body(sqs, url, budget)
    assert bodies == [body], f"the parseable twin delivered {bodies!r}, expected [{body!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
