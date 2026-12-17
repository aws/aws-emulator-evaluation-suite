"""cron-in-two-dst-observing-zones-fires-at-each-zones-current-offset."""
from __future__ import annotations

import datetime
import json
import time
import zoneinfo

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-in-two-dst-observing-zones-fires-at-each-zones-current-offset"
GROUP = "data-plane"
SERVICES = ["scheduler"]

# One northern and one southern zone: their daylight-saving seasons are opposite, so on every date
# at least one of them is on summer time and its offset differs from its standard one.
_ZONES = ("America/New_York", "Australia/Sydney")
_LEAD_S = 90
_ARRIVAL_SLACK_S = 240
_ROLE_WAIT_S = 150
_LABEL = [{"Key": "sim2real", "Value": "scheduler-dst-zones"}]


def _time_left(ctx, cap_s: float) -> float:
    """A wait bound: ``cap_s``, cut to the runner's remaining time less a margin for the message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _guarded(undo, *gone_codes: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _make_queue(ctx) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-dstz-q-"), tags={"sim2real": "scheduler-dst-zones"}
    )["QueueUrl"]
    ctx.on_cleanup(
        _guarded(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _make_role(ctx, queue_arn: str) -> str:
    """A role the scheduler principal assumes, allowed to send to the one queue only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dstz-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
    )["Role"]["Arn"]

    def _drop() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="send-one-queue")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        _guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="send-one-queue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    return arn


def _create(ctx, **kwargs) -> str:
    """CreateSchedule, retried only while the new role is not yet assumable."""
    sch = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-dstz-s-")
    bound = _time_left(ctx, _ROLE_WAIT_S)
    deadline = time.monotonic() + bound
    while True:
        try:
            sch.create_schedule(Name=name, **kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(
        _guarded(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException")
    )
    return name


def _instant(rendered: str, zone) -> datetime.datetime:
    """The absolute instant of a rendered scheduled time, reading a naive rendering in ``zone``."""
    parsed = datetime.datetime.fromisoformat(rendered.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=zone) if parsed.tzinfo is None else parsed


# timing:real-time — schedule: 90 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A cron() in each of two DST-observing zones, its fields set to one UTC instant at that zone's
    current daylight-saving-adjusted offset, fires at that instant in both zones.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    queue_url, queue_arn = _make_queue(ctx)
    role_arn = _make_role(ctx, queue_arn)

    # Absorb role propagation on a schedule a day away before the tested minute is chosen.
    tomorrow = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    warm = _create(
        ctx,
        ScheduleExpression=f"at({tomorrow.strftime('%Y-%m-%dT%H:%M:%S')})",
        FlexibleTimeWindow={"Mode": "OFF"},
        State="DISABLED",
        Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": "{}"},
    )
    sch.delete_schedule(Name=warm)

    now = datetime.datetime.now(datetime.timezone.utc)
    nominal = (now + datetime.timedelta(seconds=_LEAD_S + 60)).replace(second=0, microsecond=0)
    zones = {z: zoneinfo.ZoneInfo(z) for z in _ZONES}
    summer = [z for z, tz in zones.items() if nominal.astimezone(tz).dst()]
    assert summer, (
        f"neither {_ZONES!r} is on daylight saving time at {nominal.isoformat()} by the runner's "
        "time zone data; the expectation cannot be derived"
    )

    markers = {}
    for zone_name, tz in zones.items():
        local = nominal.astimezone(tz)
        expression = f"cron({local.minute} {local.hour} {local.day} {local.month} ? {local.year})"
        marker = ctx.unique_name("dst-")
        name = _create(
            ctx,
            ScheduleExpression=expression,
            ScheduleExpressionTimezone=zone_name,
            FlexibleTimeWindow={"Mode": "OFF"},
            Target={
                "Arn": queue_arn,
                "RoleArn": role_arn,
                "Input": json.dumps({"m": marker, "at": "<aws.scheduler.scheduled-time>"}),
            },
        )
        stored = sch.get_schedule(Name=name)
        assert stored["ScheduleExpressionTimezone"] == zone_name, (
            f"GetSchedule reports zone {stored['ScheduleExpressionTimezone']!r}, expected {zone_name!r}"
        )
        markers[marker] = (zone_name, tz, expression)

    seen: dict[str, list[str]] = {}
    wait = _time_left(ctx, (nominal - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
                      + _ARRIVAL_SLACK_S)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and set(seen) != set(markers):
        for msg in sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            body = json.loads(msg["Body"])
            seen.setdefault(body["m"], []).append(body["at"])

    missing = {markers[m][0]: markers[m][2] for m in markers if m not in seen}
    assert not missing, (
        f"no invocation within {wait:.0f}s for the zone(s) {missing!r} due at {nominal.isoformat()} "
        f"(zones on summer time: {summer!r}); arrivals were {seen!r}"
    )
    for marker, (zone_name, tz, expression) in markers.items():
        instants = [_instant(r, tz) for r in seen[marker]]
        assert instants == [nominal], (
            f"{expression} in {zone_name} reported scheduled time(s) {seen[marker]!r}; its fields "
            f"at the zone's current offset {nominal.astimezone(tz).utcoffset()} denote "
            f"{nominal.isoformat()}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
