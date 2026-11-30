"""create-secret-under-a-key-pending-deletion-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-under-a-key-pending-deletion-rejected"
GROUP = "customer-key-state"
SERVICES = ["kms", "secretsmanager"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises, the message cut before any trailing
    ``(Service: ...)`` transport detail; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], message.split(" (Service: ", 1)[0]
    raise AssertionError(f"the call was expected to be refused, but it succeeded: {result!r}")


def _schedule_if_live(kms, key_id: str) -> None:
    """Leave the key pending deletion; one already pending needs nothing more."""
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _drop_secret(sm, name: str) -> None:
    """Force-delete the secret, then poll DescribeSecret until it answers not-found."""
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(20):
        try:
            sm.describe_secret(SecretId=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"secret {name} is still described after a forced delete and 40 s of reads")


def _key_state(kms, key_id: str, want: str) -> str:
    """Poll DescribeKey until KeyState is ``want``, or raise naming the last state."""
    state = ""
    for _ in range(15):
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state == want:
            return state
        time.sleep(2)
    raise AssertionError(f"key state stayed {state!r}; expected it to reach {want!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A customer managed key scheduled for deletion cannot encrypt a new secret: CreateSecret is
    refused and stores nothing; after CancelKeyDeletion and EnableKey the same request stores the value.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")

    key = kms.create_key(
        Description="sim2real-xsvc key scheduled for deletion before any secret uses it",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_if_live(kms, k))

    pending = kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    assert pending["KeyState"] == "PendingDeletion", (
        f"ScheduleKeyDeletion reported state {pending.get('KeyState')!r}, expected 'PendingDeletion'"
    )

    name = ctx.unique_name("sim2real-xsvc-pendingkey-")
    payload = f"stored-under-{name}"
    ctx.on_cleanup(lambda n=name: _drop_secret(sm, n))

    def store():
        return sm.create_secret(
            Name=name,
            KmsKeyId=key_arn,
            SecretString=payload,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    got = _refusal(store)
    assert got == ("PreconditionNotMetException", f"{key_arn} is pending deletion."), (
        f"CreateSecret under the key pending deletion answered {got!r}"
    )
    missing = _refusal(lambda: sm.describe_secret(SecretId=name))
    assert missing == (
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret.",
    ), f"after the refused create, DescribeSecret answered {missing!r}"

    kms.cancel_key_deletion(KeyId=key_id)
    _key_state(kms, key_id, "Disabled")
    kms.enable_key(KeyId=key_id)
    _key_state(kms, key_id, "Enabled")

    stored = store()
    assert stored["Name"] == name, f"CreateSecret returned name {stored['Name']!r}, expected {name!r}"
    back = sm.get_secret_value(SecretId=name)["SecretString"]
    assert back == payload, f"the stored secret reads back {back!r}, expected {payload!r}"
    meta = sm.describe_secret(SecretId=name)
    assert meta.get("KmsKeyId") == key_arn, (
        f"DescribeSecret KmsKeyId is {meta.get('KmsKeyId')!r}, expected the restored key's ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
