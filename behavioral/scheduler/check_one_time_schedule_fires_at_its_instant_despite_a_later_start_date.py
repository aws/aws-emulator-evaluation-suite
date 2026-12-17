"""one-time-schedule-fires-at-its-instant-despite-a-later-start-date."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-time-schedule-fires-at-its-instant-despite-a-later-start-date"
GROUP = "schedule-expressions"
SERVICES = ["scheduler"]

_LEAD_S = 75
_DELIVERY_TIMEOUT_S = 210
_START_DATE_DELAY = timedelta(days=1)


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


def _queue(ctx, sqs) -> tuple[str, str]:
    """A standard queue the schedule delivers into: (url, arn)."""
    name = ctx.unique_name("sim2real-sched-at-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert url.rstrip("/").rsplit("/", 1)[-1] == name, (
        f"queue {name!r} came back with QueueUrl ending {url.rstrip('/').rsplit('/', 1)[-1]!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{name}", arn), (
        f"QueueArn {arn!r} is not the ARN of queue {name!r} in this account and Region"
    )
    return url, arn


def _role(ctx, queue_arn: str) -> str:
    """An execution role the scheduler assumes, allowed to send only to ``queue_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sched-at-")[:64]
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned {arn!r}, not the ARN of role {name!r}"
    )
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"), "NoSuchEntity")
    )
    return arn


def _create_at(sch, name: str, target: dict) -> tuple[datetime, datetime]:
    """Create the at() schedule, re-anchored each try while the new role is not yet usable.

    Returns (the at() instant, the StartDate sent).
    """
    delay = 2.0
    for attempt in range(8):
        fire = (datetime.now(timezone.utc) + timedelta(seconds=_LEAD_S)).replace(microsecond=0)
        start = fire + _START_DATE_DELAY
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=f"at({fire.strftime('%Y-%m-%dT%H:%M:%S')})",
                StartDate=start,
                FlexibleTimeWindow={"Mode": "OFF"},
                Target=target,
            )
            return fire, start
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _take(sqs, url: str) -> list[str]:
    """Bodies of what one long poll receives, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    bodies = []
    for m in got.get("Messages", []):
        bodies.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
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
    """A one-time at() schedule whose StartDate is a day after its instant still fires at that
    instant, and the scheduled time it reports is the at() instant: one-time schedules ignore
    StartDate, so a target that waits for it never delivers.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")
    url, queue_arn = _queue(ctx, sqs)
    role_arn = _role(ctx, queue_arn)

    marker = ctx.unique_name("at-start-")
    name = ctx.unique_name("sim2real-sched-at-")[:64]
    target = {
        "Arn": queue_arn,
        "RoleArn": role_arn,
        "Input": json.dumps({"marker": marker, "scheduled": "<aws.scheduler.scheduled-time>"}),
    }
    fire, start = _create_at(sch, name, target)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))

    got = sch.get_schedule(Name=name)
    assert got["State"] == "ENABLED", f"the at() schedule reports State {got['State']!r}"
    assert got["ScheduleExpression"] == f"at({fire.strftime('%Y-%m-%dT%H:%M:%S')})", (
        f"GetSchedule returned expression {got['ScheduleExpression']!r}"
    )

    bodies: list[str] = []
    deadline = time.monotonic() + _LEAD_S + _DELIVERY_TIMEOUT_S
    while time.monotonic() < deadline and not bodies:
        bodies = [b for b in _take(sqs, url) if marker in b]
    assert bodies, (
        f"the at() schedule for {fire.isoformat()} with StartDate {start.isoformat()} delivered "
        f"nothing within {_LEAD_S + _DELIVERY_TIMEOUT_S}s of creation"
    )
    payloads = [json.loads(b) for b in bodies]
    assert {p["marker"] for p in payloads} == {marker}, f"unexpected payloads {payloads!r}"
    scheduled = {p["scheduled"] for p in payloads}
    assert scheduled == {fire.strftime("%Y-%m-%dT%H:%M:%SZ")}, (
        f"the delivered scheduled time was {sorted(scheduled)!r}, expected the at() instant "
        f"{fire.strftime('%Y-%m-%dT%H:%M:%SZ')!r} rather than the StartDate {start.isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
