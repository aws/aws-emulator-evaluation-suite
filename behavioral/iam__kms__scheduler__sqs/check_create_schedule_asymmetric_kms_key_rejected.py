"""create-schedule-asymmetric-kms-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-asymmetric-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["iam", "kms", "scheduler", "sqs"]

_ROLE_READY_S = 120


@tags(
    "axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Scheduler encrypts only with symmetric KMS keys: CreateSchedule and UpdateSchedule refuse an
    RSA key, while the same schedule with a symmetric key is accepted and keeps that key.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    symmetric = _key(ctx, kms, "SYMMETRIC_DEFAULT")
    rsa = _key(ctx, kms, "RSA_2048")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-asym-q-"), tags={"sim2real": "true"}
    )["QueueUrl"]
    ctx.on_cleanup(_unless(lambda: sqs.delete_queue(QueueUrl=url),
                           "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_arn = _role(ctx, queue_arn, [symmetric])

    shape = {
        "ScheduleExpression": "rate(12 hours)", "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "asym-probe"},
    }

    kept = ctx.unique_name("sim2real-xsvc-asym-ok-")
    _create_with_assumable_role(sch, Name=kept, KmsKeyArn=symmetric, **shape)
    ctx.on_cleanup(lambda: _delete_and_confirm(sch, kept))

    refused = ctx.unique_name("sim2real-xsvc-asym-no-")
    got = _refusal(lambda: sch.create_schedule(Name=refused, KmsKeyArn=rsa, **shape))
    _names_asymmetric_key(got, rsa, "CreateSchedule")
    _schedule_absent(_refusal(lambda: sch.get_schedule(Name=refused)), refused)

    got = _refusal(lambda: sch.update_schedule(Name=kept, KmsKeyArn=rsa, **shape))
    _names_asymmetric_key(got, rsa, "UpdateSchedule")
    after = sch.get_schedule(Name=kept)
    assert after.get("KmsKeyArn") == symmetric, (
        "the refused UpdateSchedule changed the schedule's KmsKeyArn away from its symmetric key"
    )


def _names_asymmetric_key(got: tuple[str, str], key_arn: str, op: str) -> None:
    """The refusal is a ValidationException that names the key, calls it asymmetric and asks for
    a symmetric key; the key ARN is matched by relation, the fixed text around it exactly."""
    code, message = got
    assert code == "ValidationException", f"{op} with an RSA_2048 key answered {got!r}"
    assert message.startswith("The KMS key ") and message.endswith(
        " you provided is an asymmetric key. EventBridge Scheduler requires symmetric keys to "
        "encrypt and decrypt your data at rest."
    ), f"{op} refusal of the RSA_2048 key reads {message!r}"
    key_id = key_arn.rsplit("/", 1)[-1]
    assert key_id in message, f"{op} refusal does not name the RSA_2048 key: {message!r}"


def _schedule_absent(got: tuple[str, str], name: str) -> None:
    """GetSchedule answers ResourceNotFoundException naming the schedule that was refused."""
    code, message = got
    assert code == "ResourceNotFoundException", (
        f"GetSchedule of the refused schedule answered {got!r}, expected ResourceNotFoundException"
    )
    assert message.startswith("Schedule ") and message.endswith(" does not exist."), (
        f"GetSchedule of the refused schedule answered {message!r}"
    )
    assert name in message, f"the not-found message does not name the schedule: {message!r}"


def _key(ctx, kms, spec: str) -> str:
    key_id = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-asym-key-"), KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT", Tags=[{"TagKey": "sim2real", "TagValue": "true"}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    return kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) ``fn`` is refused with; its success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal but the call succeeded: {answer!r}")


def _unless(undo, code: str):
    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return _do


def _role(ctx, queue_arn: str, key_arns: list[str]) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-asym-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _purge_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName="send-decrypt", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arns},
        ],
    }))
    return arn


def _purge_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_with_assumable_role(sch, **kwargs) -> None:
    """CreateSchedule, retried only while the new execution role is not yet assumable."""
    limit = time.monotonic() + _ROLE_READY_S
    for attempt in range(10):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", "").lower():
                raise
            if attempt == 9 or time.monotonic() > limit:
                raise
        time.sleep(min(2 ** attempt, 15))


def _delete_and_confirm(sch, name: str) -> None:
    """Delete the schedule, then poll until it reads as not found."""
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(30):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule {name} still exists after DeleteSchedule")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
