"""update-schedule-to-kms-key-outside-its-arn-context-rejected-keeps-current-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-to-kms-key-outside-its-arn-context-rejected-keeps-current-key"
GROUP = "encryption"
SERVICES = ["scheduler"]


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


def _error_of(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refusal; an accepted call is an assertion failure."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted when a refusal was expected: {reply!r}")


def _policy(root_arn: str, context_arns: list[str]) -> str:
    """Account admin, with data keys denied for any schedule context not in ``context_arns``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Root", "Effect": "Allow", "Principal": {"AWS": root_arn},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "ScopedDataKeys", "Effect": "Deny", "Principal": "*",
             "Action": "kms:GenerateDataKey", "Resource": "*",
             "Condition": {"StringNotEquals": {
                 "kms:EncryptionContext:aws:scheduler:schedule:arn": context_arns}}},
        ],
    })


def _gone(sch, name: str) -> None:
    """Delete the schedule and poll GetSchedule until it is not found."""
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + 20
    while True:
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"GetSchedule still finds {name} 20 s after its delete")
        time.sleep(2)


def _retrying(call, **request) -> dict:
    """A create or update, retried with backoff while a new role or key policy settles."""
    wait = 2.0
    for attempt in range(10):
        try:
            return call(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule onto a customer key whose policy denies data keys for this schedule's ARN
    context is refused and the schedule keeps the key it had; listing its ARN lets the same update in.
    """
    sch = ctx.client("scheduler")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kmsupd-")
    role_name = ctx.unique_name("sim2real-kmsupd-role-")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    root_arn = f"arn:{partition}:iam::{ctx.account}:root"
    schedule_arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/default/{name}"
    elsewhere_arn = schedule_arn + "-elsewhere"

    keys = {}
    for label, scope in (("current", [schedule_arn]), ("next", [elsewhere_arn])):
        meta = kms.create_key(
            Description=f"sim2real {CHECK} {label}",
            Policy=_policy(root_arn, scope),
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        )["KeyMetadata"]
        ctx.on_cleanup(
            lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
        )
        assert re.fullmatch(
            rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
            rf"{re.escape(meta['KeyId'])}",
            meta["Arn"],
        ), f"CreateKey answered an ARN of unexpected form: {meta['Arn']!r}"
        keys[label] = meta

    bus_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default"
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole answered an ARN of unexpected form: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="bus-and-keys",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
                {"Effect": "Allow", "Action": "kms:Decrypt",
                 "Resource": [keys["current"]["Arn"], keys["next"]["Arn"]]},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bus-and-keys"),
        "NoSuchEntity",
    ))

    def request(key_arn: str) -> dict:
        return {
            "Name": name,
            "ScheduleExpression": "rate(3 days)",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "State": "DISABLED",
            "KmsKeyArn": key_arn,
            "Target": {
                "Arn": bus_arn,
                "RoleArn": role_arn,
                "Input": json.dumps({"schedule": name}),
                "EventBridgeParameters": {"DetailType": "sim2real.rekey", "Source": "sim2real.rekey"},
            },
        }

    ctx.on_cleanup(lambda: _gone(sch, name))
    created = _retrying(sch.create_schedule, **request(keys["current"]["Arn"]))
    assert created["ScheduleArn"] == schedule_arn, (
        f"CreateSchedule answered {created['ScheduleArn']!r}, expected {schedule_arn!r}"
    )
    before = sch.get_schedule(Name=name)
    assert before.get("KmsKeyArn") == keys["current"]["Arn"], (
        "the new schedule does not read back with the key it was created with"
    )

    got = _error_of(lambda: sch.update_schedule(**request(keys["next"]["Arn"])))
    assert got == (
        "ValidationException",
        f"Unable to access the KMS key {keys['next']['Arn']}. Check that the key exists, and that "
        "the IAM principal you use to call EventBridge Scheduler has permission to access the key, "
        "then try again.",
    ), f"moving the schedule onto a key scoped elsewhere answered {got!r}"

    kept = sch.get_schedule(Name=name)
    assert kept.get("KmsKeyArn") == keys["current"]["Arn"], (
        "after the refused update GetSchedule no longer names the original key"
    )
    assert kept["LastModificationDate"] == before["LastModificationDate"], (
        f"the refused update moved LastModificationDate from {before['LastModificationDate']!r} "
        f"to {kept['LastModificationDate']!r}"
    )

    kms.put_key_policy(
        KeyId=keys["next"]["KeyId"], PolicyName="default",
        Policy=_policy(root_arn, [elsewhere_arn, schedule_arn]),
    )
    _retrying(sch.update_schedule, **request(keys["next"]["Arn"]))
    moved = sch.get_schedule(Name=name)
    assert moved.get("KmsKeyArn") == keys["next"]["Arn"], (
        "once the key policy listed the schedule, the same update did not move it to that key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
