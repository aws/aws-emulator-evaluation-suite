"""create-schedule-kms-key-scoped-to-another-schedule-arn-context-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-kms-key-scoped-to-another-schedule-arn-context-rejected"
GROUP = "encryption"
SERVICES = ["scheduler"]

_CONTEXT_KEY = "kms:EncryptionContext:aws:scheduler:schedule:arn"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _key_policy(account: str, partition: str, region: str, schedule_arns: list[str]) -> str:
    """Admin for the account; data-key use only through the scheduler for the named schedules."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdmin",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "OnlyTheseSchedules",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringNotEquals": {_CONTEXT_KEY: schedule_arns}},
            },
            {
                "Sid": "OnlyThroughScheduler",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "StringNotEquals": {"kms:ViaService": f"scheduler.{region}.amazonaws.com"}
                },
            },
        ],
    })


def _delete_schedule_and_wait(sch, name: str) -> None:
    """Delete a schedule and poll until GetSchedule no longer finds it."""
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 20
    while True:
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"schedule {name} still readable 20 s after its delete")
        time.sleep(2)


def _execution_role(ctx, iam, name: str, bus_arn: str, key_arn: str) -> str:
    """A role the scheduler may assume to put events on the bus and decrypt with the key."""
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected shape: {arn!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="deliver",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _create_with_retry(sch, retry_code: str, **kwargs) -> dict:
    """CreateSchedule, retried while a new role or key policy has not yet taken effect."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sch.create_schedule(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule uses a customer key through the scheduler with the schedule's own ARN as the
    aws:scheduler:schedule:arn encryption context: a key policy naming one schedule's ARN admits
    that schedule, refuses another, and admits it once its ARN is added.
    """
    sch = ctx.client("scheduler")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    named = ctx.unique_name("sim2real-kmsctx-a-")
    other = ctx.unique_name("sim2real-kmsctx-b-")
    role_name = ctx.unique_name("sim2real-kmsctx-role-")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/default/"
    named_arn, other_arn = prefix + named, prefix + other

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=_key_policy(ctx.account, partition, ctx.region, [named_arn]),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    assert re.fullmatch(
        rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        key_arn,
    ), f"key ARN has an unexpected shape: {key_arn!r}"

    bus_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default"
    role_arn = _execution_role(ctx, iam, role_name, bus_arn, key_arn)
    target = {
        "Arn": bus_arn,
        "RoleArn": role_arn,
        "Input": json.dumps({"marker": named}),
        "EventBridgeParameters": {"DetailType": "sim2real.kms", "Source": "sim2real.kms"},
    }
    common = {
        "ScheduleExpression": "rate(1 day)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "State": "DISABLED",
        "KmsKeyArn": key_arn,
        "Target": target,
    }

    ctx.on_cleanup(lambda: _delete_schedule_and_wait(sch, named))
    created = _create_with_retry(sch, "ValidationException", Name=named, **common)
    assert created["ScheduleArn"] == named_arn, (
        f"CreateSchedule returned ARN {created['ScheduleArn']!r}, expected the default-group form"
    )
    stored_key = sch.get_schedule(Name=named).get("KmsKeyArn")
    assert stored_key == key_arn, f"GetSchedule shows KmsKeyArn {stored_key!r}, not the key used"

    ctx.on_cleanup(lambda: _delete_schedule_and_wait(sch, other))
    code, message = _refusal(lambda: sch.create_schedule(Name=other, **common))
    expected = (
        f"Unable to access the KMS key {key_arn}. Check that the key exists, and that the IAM "
        "principal you use to call EventBridge Scheduler has permission to access the key, "
        "then try again."
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a schedule whose ARN the key policy does not name was answered {code!r} {message!r}"
    )

    absent_code, absent_message = _refusal(lambda: sch.get_schedule(Name=other))
    assert (absent_code, absent_message) == (
        "ResourceNotFoundException", f"Schedule {other} does not exist."
    ), f"the refused schedule reads as {absent_code!r} {absent_message!r}"

    kms.put_key_policy(
        KeyId=key_id,
        PolicyName="default",
        Policy=_key_policy(ctx.account, partition, ctx.region, [named_arn, other_arn]),
    )
    restored = _create_with_retry(sch, "ValidationException", Name=other, **common)
    assert restored["ScheduleArn"] == other_arn, (
        f"after the key policy named it, CreateSchedule returned {restored['ScheduleArn']!r}"
    )
    stored_other = sch.get_schedule(Name=other).get("KmsKeyArn")
    assert stored_other == key_arn, f"GetSchedule shows KmsKeyArn {stored_other!r} after restore"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
