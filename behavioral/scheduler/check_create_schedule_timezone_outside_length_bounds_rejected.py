"""create-schedule-timezone-outside-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-timezone-outside-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_TAG = {"sim2real": "tz-length-bounds"}
_CRON = "cron(30 6 ? * MON *)"
_LEGAL_ZONE = "America/Argentina/Buenos_Aires"
_TOO_LONG_ZONE = "Pacific/" + "Z" * 43  # 51 characters, one past the 50-character maximum


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _sender_role(ctx, queue_arn):
    """A role Scheduler can assume, allowed only to send to ``queue_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tzb-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "scheduler.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-own-queue", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-own-queue"), "NoSuchEntity"
    ))
    return arn


def _create_once_role_is_usable(sch, **request):
    """CreateSchedule, waiting out IAM propagation of a just-created role (bounded, backing off)."""
    for attempt in range(10):
        try:
            return sch.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ScheduleExpressionTimezone is bounded to 1..50 characters: a 51-character and an empty value
    are refused and create nothing, while a real zone in bounds creates the schedule."""
    sch = ctx.client("scheduler")
    # The empty value is below the model minimum, so it is sent past the SDK's local checks.
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-tzb-q-"), tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    target = {"Arn": queue_arn, "RoleArn": _sender_role(ctx, queue_arn)}

    def request(name, zone):
        return {"Name": name, "ScheduleExpression": _CRON, "ScheduleExpressionTimezone": zone,
                "FlexibleTimeWindow": {"Mode": "OFF"}, "State": "DISABLED", "Target": target}

    legal = ctx.unique_name("sim2real-tzb-ok-")
    _create_once_role_is_usable(sch, **request(legal, _LEGAL_ZONE))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=legal), "ResourceNotFoundException"))

    long_name = ctx.unique_name("sim2real-tzb-long-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=long_name), "ResourceNotFoundException"))
    got = _refusal(lambda: sch.create_schedule(**request(long_name, _TOO_LONG_ZONE)))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_TOO_LONG_ZONE}' at 'scheduleExpressionTimezone' "
            "failed to satisfy constraint: Member must have length less than or equal to 50")
    assert got == want, f"a {len(_TOO_LONG_ZONE)}-character timezone was answered {got!r}, expected {want!r}"

    empty_name = ctx.unique_name("sim2real-tzb-empty-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=empty_name), "ResourceNotFoundException"))
    got = _refusal(lambda: raw.create_schedule(**request(empty_name, "")))
    want = ("ValidationException",
            "1 validation error detected: Value '' at 'scheduleExpressionTimezone' "
            "failed to satisfy constraint: Member must have length greater than or equal to 1")
    assert got == want, f"an empty timezone was answered {got!r}, expected {want!r}"

    for refused in (long_name, empty_name):
        got = _refusal(lambda n=refused: sch.get_schedule(Name=n))
        want = ("ResourceNotFoundException", f"Schedule {refused} does not exist.")
        assert got == want, f"reading the refused schedule gave {got!r}, expected {want!r}"

    kept = sch.get_schedule(Name=legal)
    assert kept["ScheduleExpressionTimezone"] == _LEGAL_ZONE, (
        f"the in-bounds schedule reads back timezone {kept['ScheduleExpressionTimezone']!r}, "
        f"expected {_LEGAL_ZONE!r}"
    )
    assert kept["State"] == "DISABLED", f"the in-bounds schedule reads back state {kept['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
