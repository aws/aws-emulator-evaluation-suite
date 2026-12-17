"""one-time-schedule-with-elapsed-end-date-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-time-schedule-with-elapsed-end-date-rejected"
GROUP = "schedule-expressions"
SERVICES = ["scheduler"]

_AHEAD_S = 75
_END_AHEAD_S = 30
_ARRIVAL_TIMEOUT_S = 210
_END_DATE_AGO = timedelta(hours=1)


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_queue(ctx, sqs) -> tuple[str, str]:
    """The receiving queue: (url, arn)."""
    qname = ctx.unique_name("sim2real-sched-end-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert url.rstrip("/").rsplit("/", 1)[-1] == qname, (
        f"queue {qname!r} came back with QueueUrl ending {url.rstrip('/').rsplit('/', 1)[-1]!r}"
    )
    arn =sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{qname}", arn
    ), f"queue {qname!r} reports QueueArn {arn!r}"
    return url, arn


def _make_role(ctx, queue_arn: str) -> str:
    """A role the scheduler may assume to send into the receiving queue."""
    iam = ctx.client("iam")
    rname = ctx.unique_name("sim2real-sched-end-")[:64]
    assume = {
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
    role_arn = iam.create_role(
        RoleName=rname,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=rname), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(rname)}", role_arn), (
        f"role {rname!r} came back as {role_arn!r}"
    )
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=rname, PolicyName="deliver", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=rname, PolicyName="deliver"), "NoSuchEntity"
        )
    )
    return role_arn


def _at(instant: datetime) -> str:
    return f"at({instant.strftime('%Y-%m-%dT%H:%M:%S')})"


def _create_control(sch, name: str, target: dict) -> tuple[datetime, datetime]:
    """Create the at() schedule whose EndDate is still ahead but before its instant.

    Both instants are re-anchored on each retry while the new role is not yet assumable.
    """
    pause = 2.0
    for attempt in range(8):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        instant = now + timedelta(seconds=_AHEAD_S)
        end_date = now + timedelta(seconds=_END_AHEAD_S)
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=_at(instant),
                EndDate=end_date,
                FlexibleTimeWindow={"Mode": "OFF"},
                Target=target,
            )
            return instant, end_date
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "ValidationException" and "role" in err["Message"].lower()
            if not retryable or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _drain(sqs, url: str) -> list[str]:
    """One long poll's message bodies, deleted as they are read."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    out = []
    for msg in resp.get("Messages", []):
        out.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A one-time at() schedule ignores EndDate for when it fires, yet CreateSchedule still refuses
    an EndDate that has already passed (ValidationException): the default start is now. Its legal
    neighbour, an EndDate ahead of now but before the at() instant, is accepted and fires.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")
    url, queue_arn = _make_queue(ctx, sqs)
    role_arn = _make_role(ctx, queue_arn)
    marker = ctx.unique_name("end-ahead-")
    target = {"Arn": queue_arn, "RoleArn": role_arn, "Input": marker}

    control = ctx.unique_name("sim2real-sched-end-ok-")[:64]
    instant, end_ahead = _create_control(sch, control, target)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=control), "ResourceNotFoundException"))
    stored = sch.get_schedule(Name=control)
    assert stored["State"] == "ENABLED", f"the control schedule reports State {stored['State']!r}"
    assert stored.get("EndDate") == end_ahead, (
        f"the control schedule reports EndDate {stored.get('EndDate')!r}, expected {end_ahead!r}"
    )

    refused_name = ctx.unique_name("sim2real-sched-end-past-")[:64]
    elapsed = (datetime.now(timezone.utc) - _END_DATE_AGO).replace(microsecond=0)
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule(Name=refused_name), "ResourceNotFoundException")
    )
    refused = _refusal(
        lambda: sch.create_schedule(
            Name=refused_name,
            ScheduleExpression=_at(instant),
            EndDate=elapsed,
            FlexibleTimeWindow={"Mode": "OFF"},
            Target=target,
        )
    )
    assert refused == (
        "ValidationException",
        "The StartDate you specify must come before the EndDate.",
    ), f"an at() schedule with an EndDate already passed was answered {refused!r}"
    absent = _refusal(lambda: sch.get_schedule(Name=refused_name))
    assert absent == ("ResourceNotFoundException", f"Schedule {refused_name} does not exist."), (
        f"reading the refused at() schedule gave {absent!r}"
    )

    seen: list[str] = []
    deadline = time.monotonic() + _AHEAD_S + _ARRIVAL_TIMEOUT_S
    while time.monotonic() < deadline and not seen:
        seen = [b for b in _drain(sqs, url) if b == marker]
    assert seen, (
        f"the at() schedule for {instant.isoformat()} whose EndDate {end_ahead.isoformat()} "
        f"passed before its instant delivered nothing within {_AHEAD_S + _ARRIVAL_TIMEOUT_S}s"
    )
    assert set(seen) == {marker}, f"the queue received {seen!r}, expected only {marker!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
