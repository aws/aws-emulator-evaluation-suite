"""update-schedule-dead-letter-config-receives-the-refused-invocation."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-dead-letter-config-receives-the-refused-invocation"
GROUP = "dead-letter"
SERVICES = ["scheduler"]

_SEND_MESSAGE = "arn:aws:scheduler:::aws-sdk:sqs:sendMessage"
_FIRE_AFTER_S = 90
_DLQ_TIMEOUT_S = 240
# SQS refuses a DelaySeconds above 900 for SendMessage, so every invocation is refused.
_OUT_OF_RANGE_DELAY = 901


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    """A standard queue: (url, arn)."""
    qn = ctx.unique_name(f"sim2real-sched-dlu-{label}-")
    url = sqs.create_queue(QueueName=qn, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert url.rstrip("/").rsplit("/", 1)[-1] == qn, (
        f"queue {qn!r} came back with QueueUrl ending {url.rstrip('/').rsplit('/', 1)[-1]!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{qn}", arn), (
        f"queue {qn!r} has QueueArn {arn!r}"
    )
    return url, arn


def _role(ctx, queue_arns: list[str]) -> str:
    """The execution role: it may send to the target queue and to both dead-letter queues."""
    iam = ctx.client("iam")
    rn = ctx.unique_name("sim2real-sched-dlu-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=rn, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=rn), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(rn)}", arn), (
        f"role {rn!r} has ARN {arn!r}"
    )
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }
    iam.put_role_policy(RoleName=rn, PolicyName="send", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=rn, PolicyName="send"), "NoSuchEntity")
    )
    return arn


def _schedule_args(name: str, instant: datetime, target: dict) -> dict:
    return {
        "Name": name,
        "ScheduleExpression": f"at({instant.strftime('%Y-%m-%dT%H:%M:%S')})",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": target,
    }


def _create(sch, name: str, instant: datetime, target: dict) -> str:
    """CreateSchedule, retried while the fresh role is not yet assumable; returns the ARN."""
    pause = 2.0
    for attempt in range(8):
        try:
            return sch.create_schedule(**_schedule_args(name, instant, target))["ScheduleArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _pull(sqs, url: str) -> list[dict]:
    """One long poll's messages with their attributes, deleted once read."""
    resp = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
        MessageAttributeNames=["All"],
    )
    msgs = resp.get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _depth(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]) + int(
        attrs["ApproximateNumberOfMessagesNotVisible"]
    )


# timing:real-time — schedule: 90 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A DeadLetterConfig added by UpdateSchedule receives the event of an invocation the target
    refuses, while a twin whose update omits its DeadLetterConfig fires, deletes itself after
    completion and delivers nothing to that queue: UpdateSchedule replaces the whole target.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")
    target_url, target_arn = _queue(ctx, sqs, "tgt")
    added_url, added_arn = _queue(ctx, sqs, "add")
    dropped_url, dropped_arn = _queue(ctx, sqs, "drop")
    role_arn = _role(ctx, [target_arn, added_arn, dropped_arn])

    marker = ctx.unique_name("dlq-update-")
    payload = json.dumps(
        {"QueueUrl": target_url, "MessageBody": marker, "DelaySeconds": _OUT_OF_RANGE_DELAY}
    )
    base = {
        "Arn": _SEND_MESSAGE,
        "RoleArn": role_arn,
        "Input": payload,
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
    }
    instant = (datetime.now(timezone.utc) + timedelta(seconds=_FIRE_AFTER_S)).replace(microsecond=0)

    adds = ctx.unique_name("sim2real-sched-dlu-add-")[:64]
    adds_arn = _create(sch, adds, instant, base)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=adds), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:scheduler:{re.escape(ctx.region)}:{ctx.account}:schedule/default/{adds}",
        adds_arn,
    ), f"CreateSchedule returned ScheduleArn {adds_arn!r}"
    drops = ctx.unique_name("sim2real-sched-dlu-drop-")[:64]
    _create(sch, drops, instant, {**base, "DeadLetterConfig": {"Arn": dropped_arn}})
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=drops), "ResourceNotFoundException"))

    with_dlq = {**base, "DeadLetterConfig": {"Arn": added_arn}}
    sch.update_schedule(**_schedule_args(adds, instant, with_dlq))
    sch.update_schedule(**_schedule_args(drops, instant, base), ActionAfterCompletion="DELETE")
    updated = time.monotonic()

    after_add = sch.get_schedule(Name=adds)["Target"]
    assert after_add.get("DeadLetterConfig") == {"Arn": added_arn}, (
        f"after UpdateSchedule added it, the target carries {after_add.get('DeadLetterConfig')!r}"
    )
    after_drop = sch.get_schedule(Name=drops)["Target"]
    assert "DeadLetterConfig" not in after_drop, (
        f"after UpdateSchedule omitted it, the target still carries {after_drop['DeadLetterConfig']!r}"
    )
    twin_action = sch.get_schedule(Name=drops).get("ActionAfterCompletion")
    assert twin_action == "DELETE", f"the twin reports ActionAfterCompletion {twin_action!r}"

    dead: list[dict] = []
    deadline = updated + _FIRE_AFTER_S + _DLQ_TIMEOUT_S
    while time.monotonic() < deadline and not dead:
        dead = _pull(sqs, added_url)
    # The dead-letter latency counts from the at() instant both schedules share.
    latency = max(0.0, (datetime.now(timezone.utc) - instant).total_seconds())
    assert dead, (
        f"the DeadLetterConfig queue added by UpdateSchedule received nothing within "
        f"{_FIRE_AFTER_S + _DLQ_TIMEOUT_S}s of the update"
    )
    event = dead[0]
    attrs = {k: v.get("StringValue") for k, v in event.get("MessageAttributes", {}).items()}
    expected = {
        "ERROR_CODE": "InvalidParameterValue",
        "ERROR_MESSAGE": (
            f"Value {_OUT_OF_RANGE_DELAY} for parameter DelaySeconds is invalid. "
            "Reason: DelaySeconds must be >= 0 and <= 900."
        ),
        "RETRY_ATTEMPTS": "0",
        "SCHEDULE_ARN": adds_arn,
        "SCHEDULED_TIME": instant.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "TARGET_ARN": _SEND_MESSAGE,
    }
    wrong = {k: (want, attrs.get(k)) for k, want in expected.items() if attrs.get(k) != want}
    assert not wrong, f"dead-letter event attributes differ (expected, actual): {wrong!r}"
    assert event["Body"] == payload, (
        f"the dead-letter event body is {event['Body']!r}, expected the schedule's input {payload!r}"
    )

    stray: list[dict] = []
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        stray.extend(_pull(sqs, dropped_url))
    assert stray == [], (
        f"the queue the update removed from DeadLetterConfig received {len(stray)} message(s)"
    )
    assert _depth(sqs, target_url) == 0, "the refused SendMessage still put a message in the target"

    # The twin deletes itself once its single, refused invocation is spent.
    gone: tuple[str, str] | None = None
    left = ctx.time_left()
    cap = _DLQ_TIMEOUT_S if left is None else max(5.0, min(_DLQ_TIMEOUT_S, left - 30))
    twin_deadline = time.monotonic() + cap
    while gone is None and time.monotonic() < twin_deadline:
        try:
            sch.get_schedule(Name=drops)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        time.sleep(2)
    assert gone == ("ResourceNotFoundException", f"Schedule {drops} does not exist."), (
        f"the twin set to delete after completion read back as {gone!r} after its at() instant"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
