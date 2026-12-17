"""rate-schedule-without-start-date-fires-before-its-first-interval."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rate-schedule-without-start-date-fires-before-its-first-interval"
GROUP = "schedule-expressions"
SERVICES = ["scheduler"]

_RATE = "rate(1 hour)"
_FIRST_DELIVERY_TIMEOUT_S = 240
_DEFERRED_START = timedelta(hours=2)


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


def _new_queue(ctx, sqs, label: str) -> tuple[str, str]:
    """One receiving queue per schedule: (url, arn)."""
    qn = ctx.unique_name(f"sim2real-sched-rate-{label}-")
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


def _sender_role(ctx, queue_arns: list[str]) -> str:
    """A scheduler execution role that may send to both receiving queues."""
    iam = ctx.client("iam")
    rn = ctx.unique_name("sim2real-sched-rate-")[:64]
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
    iam.put_role_policy(RoleName=rn, PolicyName="to-queues", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=rn, PolicyName="to-queues"), "NoSuchEntity")
    )
    return arn


def _create_rate(sch, name: str, target: dict, **extra) -> None:
    """CreateSchedule for the hourly rate, retried while the fresh role is not yet assumable."""
    wait = 2.0
    for attempt in range(8):
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=_RATE, FlexibleTimeWindow={"Mode": "OFF"},
                Target=target, **extra,
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)


def _bodies(sqs, url: str, marker: str) -> list[str]:
    """Bodies carrying ``marker`` from one long poll, deleted once read."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    out = []
    for m in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if m["Body"] == marker:
            out.append(m["Body"])
    return out


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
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
    """An hourly rate schedule created without a StartDate invokes its target at once, long
    before its first hour elapses, while a twin whose StartDate is two hours out stays silent:
    without StartDate a rate schedule starts immediately.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")
    now_url, now_arn = _new_queue(ctx, sqs, "now")
    later_url, later_arn = _new_queue(ctx, sqs, "later")
    role_arn = _sender_role(ctx, [now_arn, later_arn])

    now_marker = ctx.unique_name("rate-now-")
    later_marker = ctx.unique_name("rate-later-")
    now_name = ctx.unique_name("sim2real-sched-rate-now-")[:64]
    later_name = ctx.unique_name("sim2real-sched-rate-later-")[:64]
    start = (datetime.now(timezone.utc) + _DEFERRED_START).replace(microsecond=0)

    _create_rate(
        sch, later_name, {"Arn": later_arn, "RoleArn": role_arn, "Input": later_marker},
        StartDate=start,
    )
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule(Name=later_name), "ResourceNotFoundException")
    )
    created = time.monotonic()
    _create_rate(sch, now_name, {"Arn": now_arn, "RoleArn": role_arn, "Input": now_marker})
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=now_name), "ResourceNotFoundException"))

    for name, expect_start in ((now_name, None), (later_name, start)):
        got = sch.get_schedule(Name=name)
        assert got["ScheduleExpression"] == _RATE and got["State"] == "ENABLED", (
            f"schedule {name} reads back as {got['ScheduleExpression']!r} / {got['State']!r}"
        )
        assert got.get("StartDate") == expect_start, (
            f"schedule {name} reports StartDate {got.get('StartDate')!r}, expected {expect_start!r}"
        )

    arrived: list[str] = []
    deadline = created + _FIRST_DELIVERY_TIMEOUT_S
    while time.monotonic() < deadline and not arrived:
        arrived = _bodies(sqs, now_url, now_marker)
    latency = time.monotonic() - created
    assert arrived, (
        f"the {_RATE} schedule with no StartDate delivered nothing within "
        f"{_FIRST_DELIVERY_TIMEOUT_S}s of creation; its first invocation is due immediately"
    )

    # The deferred twin is watched for three times the latency the immediate one needed.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    early: list[str] = []
    while time.monotonic() < window_end:
        early.extend(_bodies(sqs, later_url, later_marker))
    assert early == [], (
        f"the {_RATE} schedule whose StartDate is {start.isoformat()} delivered {len(early)} "
        f"message(s) before its StartDate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
