"""create-and-update-schedule-hmac-kms-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-and-update-schedule-hmac-kms-key-rejected"
GROUP = "kms-encryption"
SERVICES = ["kms", "scheduler"]

_TRIES = 10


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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _own_key(ctx, kms, **spec) -> str:
    """ARN of a new tagged key of ``spec``; its deletion is scheduled by a cleanup that runs late."""
    meta = kms.create_key(Description=ctx.unique_name("sim2real-xsvc-mackey-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec)["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))
    return meta["Arn"]


def _drop_schedule(sch, name: str) -> None:
    """Delete the schedule and read until it is gone, so the keys it used outlive it."""
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(_TRIES):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule {name} still reads back after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Scheduler encrypts only under symmetric encryption keys: an HMAC_256 key is refused by both
    CreateSchedule and UpdateSchedule, while a symmetric key in the same request shape is accepted.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    symmetric = _own_key(ctx, kms)
    hmac = _own_key(ctx, kms, KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-mackey-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-mackey-exec-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="deliver",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": symmetric}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="deliver"),
                             "NoSuchEntity"))

    kept = ctx.unique_name("sim2real-xsvc-mackey-ok-")
    refused_name = ctx.unique_name("sim2real-xsvc-mackey-no-")
    shape = {"ScheduleExpression": "rate(7 days)", "State": "DISABLED",
             "FlexibleTimeWindow": {"Mode": "OFF"},
             "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "mac-key-probe"}}

    for attempt in range(_TRIES):
        try:
            sch.create_schedule(Name=kept, KmsKeyArn=symmetric, **shape)
            break
        except ClientError as exc:
            # A just-created execution role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_schedule(sch, kept))

    # The refusal words an HMAC key the same way it words an asymmetric one.
    expected = ("ValidationException",
                f"The KMS key {hmac} you provided is an asymmetric key. EventBridge Scheduler "
                "requires symmetric keys to encrypt and decrypt your data at rest.")
    on_create = _refusal(lambda: sch.create_schedule(Name=refused_name, KmsKeyArn=hmac, **shape))
    assert on_create == expected, f"CreateSchedule with an HMAC_256 key answered {on_create!r}"
    absent = _refusal(lambda: sch.get_schedule(Name=refused_name))
    assert absent == ("ResourceNotFoundException", f"Schedule {refused_name} does not exist."), (
        f"the refused schedule reads back as {absent!r}"
    )

    on_update = _refusal(lambda: sch.update_schedule(Name=kept, KmsKeyArn=hmac, **shape))
    assert on_update == expected, f"UpdateSchedule with an HMAC_256 key answered {on_update!r}"
    after = sch.get_schedule(Name=kept)
    assert after.get("KmsKeyArn") == symmetric, (
        f"the refused update left KmsKeyArn match={after.get('KmsKeyArn') == symmetric}, "
        f"hmac={after.get('KmsKeyArn') == hmac}"
    )
    assert after["Target"]["Input"] == "mac-key-probe", (
        f"the schedule's input reads {after['Target'].get('Input')!r} after the refused update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
