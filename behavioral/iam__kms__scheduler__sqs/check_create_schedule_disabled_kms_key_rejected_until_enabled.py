"""create-schedule-disabled-kms-key-rejected-until-enabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-disabled-kms-key-rejected-until-enabled"
GROUP = "encryption"
SERVICES = ["iam", "kms", "scheduler", "sqs"]

_TRUST_WAIT_S = 120
_KEY_STATE_WAIT_S = 60


@tags(
    "axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateSchedule refuses a symmetric customer managed key while it is disabled and creates no
    schedule; once the key is enabled again the identical request is accepted and keeps the key.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    key_id = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-dis-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "true"}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    q_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-dis-q-"), tags={"sim2real": "true"}
    )["QueueUrl"]
    ctx.on_cleanup(_missing_is_fine(lambda: sqs.delete_queue(QueueUrl=q_url),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    role_arn = _exec_role(ctx, q_arn, key_arn)

    request = {
        "ScheduleExpression": "rate(1 day)", "State": "DISABLED", "KmsKeyArn": key_arn,
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": q_arn, "RoleArn": role_arn, "Input": "disabled-key-probe"},
    }

    # The role is proven assumable on a schedule without a key before the key is touched.
    warm = ctx.unique_name("sim2real-xsvc-dis-warm-")
    plain = {k: v for k, v in request.items() if k != "KmsKeyArn"}
    _create_after_trust(sch, Name=warm, **plain)
    ctx.on_cleanup(lambda: _delete_until_gone(sch, warm))

    kms.disable_key(KeyId=key_id)
    _await_key_state(kms, key_id, "Disabled")
    # Re-enabled on any path, so the key deletion registered first never meets a disabled key.
    ctx.on_cleanup(lambda: kms.enable_key(KeyId=key_id))

    name = ctx.unique_name("sim2real-xsvc-dis-sch-")
    code, message = _refused_with(lambda: sch.create_schedule(Name=name, **request))
    assert code == "ValidationException", (
        f"CreateSchedule with a disabled key answered {code!r}: {message!r}"
    )
    # The key ARN is matched by relation; the fixed text around it exactly.
    assert message.startswith("The KMS key ") and message.endswith(
        " that you provided is disabled."
    ), f"the disabled-key refusal reads {message!r}"
    assert key_id in message, f"the disabled-key refusal does not name the key: {message!r}"
    code, message = _refused_with(lambda: sch.get_schedule(Name=name))
    assert code == "ResourceNotFoundException", (
        f"GetSchedule after the refusal answered {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith("Schedule ") and message.endswith(" does not exist."), (
        f"GetSchedule after the refusal answered {message!r}"
    )
    assert name in message, f"the not-found message does not name the schedule: {message!r}"

    kms.enable_key(KeyId=key_id)
    _await_key_state(kms, key_id, "Enabled")
    sch.create_schedule(Name=name, **request)
    ctx.on_cleanup(lambda: _delete_until_gone(sch, name))
    made = sch.get_schedule(Name=name)
    assert made.get("KmsKeyArn") == key_arn, (
        "the schedule created after the key was re-enabled does not report that key as KmsKeyArn"
    )


def _await_key_state(kms, key_id: str, state: str) -> None:
    stop = time.monotonic() + _KEY_STATE_WAIT_S
    while True:
        now = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if now == state:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"key stayed {now!r}, never reached {state!r}")
        time.sleep(2)


def _refused_with(call) -> tuple[str, str]:
    """(Code, Message) of the refusal; raises when the call is accepted."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, a refusal was expected: {reply!r}")


def _missing_is_fine(undo, code: str):
    def _inner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return _inner


def _exec_role(ctx, q_arn: str, key_arn: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-dis-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _role_gone(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="queue-and-key", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": q_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
        ],
    }))
    return arn


def _role_gone(iam, role: str) -> None:
    try:
        for inline in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=inline)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_after_trust(sch, **kwargs) -> None:
    """CreateSchedule, retried only while the fresh role cannot yet be assumed."""
    stop = time.monotonic() + _TRUST_WAIT_S
    for attempt in range(10):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", "").lower():
                raise
            if attempt == 9 or time.monotonic() > stop:
                raise
        time.sleep(min(2 ** attempt, 15))


def _delete_until_gone(sch, name: str) -> None:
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
    raise AssertionError(f"schedule {name} is still readable after DeleteSchedule")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
