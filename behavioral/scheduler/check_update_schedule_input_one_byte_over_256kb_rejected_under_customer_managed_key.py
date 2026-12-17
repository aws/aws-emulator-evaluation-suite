"""update-schedule-input-one-byte-over-256kb-rejected-under-customer-managed-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-input-one-byte-over-256kb-rejected-under-customer-managed-key"
GROUP = "encryption"
SERVICES = ["scheduler"]

_LIMIT = 262144
_ROLE_ATTEMPTS = 10


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_schedule(ctx, sch, name: str, group: str):
    """Delete the schedule and wait until a read no longer finds it, before its key is retired."""

    def run_undo() -> None:
        try:
            sch.delete_schedule(Name=name, GroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + min(40.0, ctx.time_left() or 40.0)
        while True:
            try:
                sch.get_schedule(Name=name, GroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the schedule was still readable after its delete")
            time.sleep(2)

    return run_undo


def _make_key(ctx, kms) -> str:
    key = kms.create_key(
        Description="sim2real scheduler input-limit key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key["KeyId"], PendingWindowInDays=7))
    return key["Arn"]


def _make_queue(ctx, sqs) -> str:
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sched-limq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _make_role(ctx, iam, queue_arn: str, key_arn: str) -> str:
    name = ctx.unique_name("sim2real-sched-limrole-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(sch, **kwargs) -> None:
    """CreateSchedule, retried while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _ROLE_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under a customer managed key, UpdateSchedule refuses an Input one byte over 262,144 and keeps
    the stored Input, while an update to exactly 262,144 bytes is stored and read back intact.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = _make_key(ctx, kms)
    queue_arn = _make_queue(ctx, sqs)
    role_arn = _make_role(ctx, iam, queue_arn, key_arn)

    group = ctx.unique_name("sim2real-sched-limgrp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-sched-lim-")

    def request(payload: str) -> dict:
        # DISABLED on every write, so the schedule never fires and an update keeps it off.
        return {
            "Name": name, "GroupName": group, "KmsKeyArn": key_arn,
            "ScheduleExpression": "rate(1 day)", "State": "DISABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": payload},
        }

    original = json.dumps({"order": name})
    _create_when_role_assumable(sch, **request(original))
    ctx.on_cleanup(_delete_schedule(ctx, sch, name, group))

    refused = _refusal(lambda: sch.update_schedule(**request("o" * (_LIMIT + 1))))
    expected = ("ValidationException", f"The input size for the target cannot exceed {_LIMIT} bytes.")
    assert refused == expected, f"a {_LIMIT + 1}-byte Input was refused as {refused!r}, expected {expected!r}"

    kept = sch.get_schedule(Name=name, GroupName=group)
    assert kept["Target"]["Input"] == original, (
        f"the refused update replaced the stored Input with {len(kept['Target']['Input'])} bytes"
    )
    assert kept.get("KmsKeyArn") == key_arn, f"the schedule now reports KmsKeyArn {kept.get('KmsKeyArn')!r}"

    at_limit = "p" * _LIMIT
    sch.update_schedule(**request(at_limit))
    updated = sch.get_schedule(Name=name, GroupName=group)
    got = updated["Target"]["Input"]
    assert got == at_limit, (
        f"an update to exactly {_LIMIT} bytes read back as {len(got.encode())} bytes starting {got[:20]!r}"
    )
    assert updated.get("KmsKeyArn") == key_arn, (
        f"after the at-limit update the schedule reports KmsKeyArn {updated.get('KmsKeyArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
