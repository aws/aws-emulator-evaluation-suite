"""update-schedule-misspelled-timezone-rejected-and-series-keeps-original-input."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-misspelled-timezone-rejected-and-series-keeps-original-input"
GROUP = "validation"
SERVICES = ["scheduler"]

_BAD_ZONE = "America/New_Yrok"
_GOOD_ZONE = "America/New_York"
_EXPRESSION = "rate(1 minute)"
_DELIVERY_WAIT_S = 200
_ROLE_WAIT_S = 150
_LABEL = [{"Key": "sim2real", "Value": "scheduler-bad-zone-update"}]


def _time_left(ctx, cap_s: float) -> float:
    """A wait bound: ``cap_s``, cut to the runner's remaining time less a margin for the message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _unless_gone(undo, *gone_codes: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected UpdateSchedule to be refused, it returned {result!r}")


def _target(queue_arn: str, role_arn: str, marker: str) -> dict:
    return {
        "Arn": queue_arn,
        "RoleArn": role_arn,
        "Input": json.dumps({"m": marker, "at": "<aws.scheduler.scheduled-time>"}),
    }


def _when(rendered: str) -> datetime.datetime:
    parsed = datetime.datetime.fromisoformat(rendered.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.timezone.utc)


def _await_delivery(ctx, url: str, log: list, accept, what: str) -> dict:
    """Drain ``url`` into ``log`` until a body ``accept`` takes arrives; raise if none does."""
    sqs = ctx.client("sqs")
    bound = _time_left(ctx, _DELIVERY_WAIT_S)
    deadline = time.monotonic() + bound
    while time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
            "Messages", []
        ):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            log.append(json.loads(msg["Body"]))
        hit = next((b for b in log if accept(b)), None)
        if hit is not None:
            return hit
    raise AssertionError(f"no {what} within {bound:.0f}s; deliveries so far {log!r}")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:control", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """UpdateSchedule naming a zone outside the IANA database is refused and changes nothing: the
    series keeps delivering its original input, and the same update with a real zone then applies.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-badzone-q-"), tags={"sim2real": "scheduler-bad-zone-update"}
    )["QueueUrl"]
    ctx.on_cleanup(
        _unless_gone(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    role = ctx.unique_name("sim2real-badzone-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(
        _unless_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send"), "NoSuchEntity")
    )

    name = ctx.unique_name("sim2real-badzone-s-")
    original = ctx.unique_name("orig-")
    replacement = ctx.unique_name("repl-")
    deadline = time.monotonic() + _time_left(ctx, _ROLE_WAIT_S)
    while True:
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=_EXPRESSION,
                FlexibleTimeWindow={"Mode": "OFF"},
                Target=_target(queue_arn, role_arn, original),
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(_unless_gone(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))

    log: list[dict] = []
    _await_delivery(ctx, url, log, lambda b: b["m"] == original, "first invocation of the series")
    before = sch.get_schedule(Name=name)

    update = {
        "Name": name,
        "ScheduleExpression": _EXPRESSION,
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": _target(queue_arn, role_arn, replacement),
    }
    refused_at = datetime.datetime.now(datetime.timezone.utc)
    got = _refusal(lambda: sch.update_schedule(ScheduleExpressionTimezone=_BAD_ZONE, **update))
    assert got == ("ValidationException", f"Invalid timezone {_BAD_ZONE}."), (
        f"UpdateSchedule with zone {_BAD_ZONE!r} answered {got!r}"
    )

    kept = sch.get_schedule(Name=name)
    assert (kept["Target"]["Input"], kept["ScheduleExpressionTimezone"]) == (
        before["Target"]["Input"], before["ScheduleExpressionTimezone"]
    ), f"the refused update changed the schedule: before {before!r}, after {kept!r}"

    later = _await_delivery(
        ctx, url, log, lambda b: _when(b["at"]) > refused_at, "invocation scheduled after the refusal"
    )
    assert later["m"] == original, (
        f"the invocation scheduled after the refused update carried {later!r}, not the original input"
    )
    assert all(b["m"] == original for b in log), (
        f"the refused update's input reached the queue: {log!r}"
    )

    sch.update_schedule(ScheduleExpressionTimezone=_GOOD_ZONE, **update)
    applied = sch.get_schedule(Name=name)
    assert applied["ScheduleExpressionTimezone"] == _GOOD_ZONE, (
        f"zone after the valid update is {applied['ScheduleExpressionTimezone']!r}, not {_GOOD_ZONE!r}"
    )
    _await_delivery(ctx, url, log, lambda b: b["m"] == replacement, "invocation with the updated input")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
