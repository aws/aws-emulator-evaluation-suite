"""cron-on-skipped-spring-forward-time-rejected-in-dst-zone-accepted-in-utc."""
from __future__ import annotations

import datetime
import json
import time
from zoneinfo import ZoneInfo

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-on-skipped-spring-forward-time-rejected-in-dst-zone-accepted-in-utc"
GROUP = "schedule-expression"
SERVICES = ["scheduler"]

_ZONE = "America/Los_Angeles"
_UTC = datetime.timezone.utc


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateSchedule to be refused, it returned {result!r}")


def _spring_forward_day(year: int, zone: ZoneInfo) -> datetime.date:
    """The day of ``year`` on which ``zone`` moves its clocks forward."""
    day = datetime.date(year, 1, 1)
    while day.year == year:
        start = datetime.datetime(day.year, day.month, day.day, 0, 0, tzinfo=zone)
        end = datetime.datetime(day.year, day.month, day.day, 12, 0, tzinfo=zone)
        if end.utcoffset() > start.utcoffset():
            return day
        day += datetime.timedelta(days=1)
    raise AssertionError(f"{zone.key} has no spring-forward day in {year}")


def _send_role(ctx, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume that can send only to ``queue_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dstgap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _create_once_role_is_assumable(sched, **request):
    """CreateSchedule, retried with backoff only while the new role cannot yet be assumed."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sched.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cron naming only a local time a DST zone skips on its spring-forward day never fires, so
    CreateSchedule refuses it there; the same cron in UTC, which has no DST, is accepted, as is the
    zone's next existing hour that day.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")
    zone = ZoneInfo(_ZONE)

    year = datetime.datetime.now(_UTC).year + 1
    day = _spring_forward_day(year, zone)
    skipped = datetime.datetime(day.year, day.month, day.day, 2, 30, tzinfo=zone)
    round_trip = skipped.astimezone(_UTC).astimezone(zone)
    assert (round_trip.hour, round_trip.minute) != (2, 30), (
        f"02:30 on {day.isoformat()} exists in {_ZONE}; the day computed is not a spring-forward day"
    )
    gap_cron = f"cron(30 2 {day.day} {day.month} ? {day.year})"
    after_cron = f"cron(30 3 {day.day} {day.month} ? {day.year})"

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-dstgap-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    target = {"Arn": queue_arn, "RoleArn": _send_role(ctx, queue_arn)}

    # A fixed StartDate a day ahead, so the refusal names a value this run chose.
    now = datetime.datetime.now(_UTC).replace(second=0, microsecond=0)
    start = now + datetime.timedelta(days=1)

    def request(name: str, expression: str, timezone: str) -> dict:
        return {"Name": name, "ScheduleExpression": expression,
                "ScheduleExpressionTimezone": timezone, "StartDate": start,
                "FlexibleTimeWindow": {"Mode": "OFF"}, "Target": target}

    in_utc = ctx.unique_name("sim2real-dstgap-utc-")
    _create_once_role_is_assumable(sched, **request(in_utc, gap_cron, "UTC"))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=in_utc),
                             "ResourceNotFoundException"))
    stored = sched.get_schedule(Name=in_utc)
    got = (stored["ScheduleExpression"], stored["ScheduleExpressionTimezone"])
    assert got == (gap_cron, "UTC"), f"the UTC schedule read back as {got!r}"

    after = ctx.unique_name("sim2real-dstgap-after-")
    sched.create_schedule(**request(after, after_cron, _ZONE))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=after),
                             "ResourceNotFoundException"))
    stored = sched.get_schedule(Name=after)
    got = (stored["ScheduleExpression"], stored["ScheduleExpressionTimezone"])
    assert got == (after_cron, _ZONE), f"the 03:30 {_ZONE} schedule read back as {got!r}"

    in_zone = ctx.unique_name("sim2real-dstgap-zone-")
    refused = _refusal(lambda: sched.create_schedule(**request(in_zone, gap_cron, _ZONE)))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=in_zone),
                             "ResourceNotFoundException"))
    want = ("ValidationException",
            f"The schedule expressions {gap_cron}, with StartDate {start:%Y-%m-%dT%H:%M} and "
            f"EndDate null, is invalid because the scheduled invocation does not exist in the "
            f"'{_ZONE}' time zone due to daylight-savings time.")
    assert refused == want, (
        f"a cron on the skipped 02:30 in {_ZONE} was answered {refused!r}, expected {want!r}"
    )
    absent = _refusal(lambda: sched.get_schedule(Name=in_zone))
    want_absent = ("ResourceNotFoundException", f"Schedule {in_zone} does not exist.")
    assert absent == want_absent, f"after the refusal GetSchedule answered {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
