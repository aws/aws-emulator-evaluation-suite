"""via-service-scoped-key-serves-schedule-create-and-read-while-direct-data-key-is-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "via-service-scoped-key-serves-schedule-create-and-read-while-direct-data-key-is-denied"
GROUP = "kms-encryption"
SERVICES = ["kms", "scheduler"]

_TRIES = 10
_KEY_USES = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]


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
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _is_policy_denial(refusal: tuple[str, str], tail: str) -> bool:
    """True for the key-policy AccessDeniedException whose message is "User: <caller>" + ``tail``."""
    code, message = refusal
    return code == "AccessDeniedException" and message.startswith("User: ") and message.endswith(tail)


def _drop_schedule(sch, name: str) -> None:
    """Delete the schedule and read until it is gone, so the key it used outlives it."""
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


def _policy(root: str, via: str | None) -> str:
    """Key policy administered by the account; with ``via``, key use outside that service is denied."""
    statements = [{"Sid": "AccountAdministers", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": "kms:*", "Resource": "*"}]
    if via:
        statements.append({"Sid": "UseOnlyThroughScheduler", "Effect": "Deny",
                           "Principal": {"AWS": root}, "Action": _KEY_USES, "Resource": "*",
                           "Condition": {"StringNotEquals": {"kms:ViaService": via}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule and GetSchedule reach KMS through the scheduler endpoint, so a key usable only
    via kms:ViaService of scheduler seals and reopens a schedule's input; a direct GenerateDataKey is
    denied until that condition is dropped.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    partition = sch.meta.partition
    root = f"arn:{partition}:iam::{ctx.account}:root"
    meta = kms.create_key(Description=ctx.unique_name("sim2real-xsvc-viakey-"),
                          Policy=_policy(root, f"scheduler.{ctx.region}.amazonaws.com"),
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    # Registered first so it runs last, once the schedule using the key is gone.
    ctx.on_cleanup(lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))
    key_arn = meta["Arn"]

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-via-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-via-exec-")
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
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="deliver"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-via-sch-")
    payload = ctx.unique_name("via-scheduler-input-")
    for attempt in range(_TRIES):
        try:
            sch.create_schedule(
                Name=name, KmsKeyArn=key_arn, State="DISABLED", FlexibleTimeWindow={"Mode": "OFF"},
                ScheduleExpression="rate(7 days)",
                Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": payload},
            )
            break
        except ClientError as exc:
            # A just-created execution role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_schedule(sch, name))
    # GetSchedule hands back the input only after decrypting its data key through the scheduler.
    sealed = sch.get_schedule(Name=name)
    assert sealed.get("KmsKeyArn") == key_arn and sealed["Target"]["Input"] == payload, (
        f"GetSchedule reads KmsKeyArn match={sealed.get('KmsKeyArn') == key_arn}, "
        f"Input {sealed['Target'].get('Input')!r}"
    )

    # The message opens with the caller's own ARN; the rest is fixed by the action and this key.
    tail = (f" is not authorized to perform: kms:GenerateDataKey on resource: {key_arn} "
            "with an explicit deny in a resource-based policy")
    direct = _refusal(lambda: kms.generate_data_key(KeyId=key_arn, KeySpec="AES_256"))
    assert _is_policy_denial(direct, tail), (
        f"a direct GenerateDataKey answered {direct[0]!r}; message as expected: "
        f"{_is_policy_denial(direct, tail)}"
    )

    # Dropping only the ViaService denial makes the same direct request succeed.
    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=_policy(root, None))
    data_key = None
    for attempt in range(_TRIES):
        try:
            data_key = kms.generate_data_key(KeyId=key_arn, KeySpec="AES_256")
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not _is_policy_denial(seen, tail) or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert len(data_key["Plaintext"]) == 32 and data_key["KeyId"] == key_arn, (
        f"the restored GenerateDataKey returned {len(data_key['Plaintext'])} plaintext bytes, "
        f"key match={data_key['KeyId'] == key_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
