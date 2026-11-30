"""create-secret-under-a-disabled-cmk-rejected-until-the-key-is-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-under-a-disabled-cmk-rejected-until-the-key-is-enabled"
GROUP = "customer-key-state"
SERVICES = ["kms", "secretsmanager"]

_DISABLED = "The operation failed because the specified KMS key is disabled."


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it succeeded: {result!r}")


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _secret_gone(sm, name: str) -> None:
    """Force-delete the secret by name and wait until DescribeSecret answers not-found."""
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            sm.describe_secret(SecretId=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"secret {name} still described 40s after a forced delete")


def _after_enable(fn, attempts: int = 8):
    """Run ``fn`` while a just-enabled key still reads as disabled, a bounded backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            still_disabled = exc.response["Error"].get("Message") == _DISABLED
            if not still_disabled or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable: the retry loop always returns or raises")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CreateSecret with a value under a disabled customer managed key is refused and stores no secret;
    once the key is enabled the identical request creates it and the value reads back.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")

    key_id = kms.create_key(
        Description="sim2real-xsvc key for a refused secret create",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    kms.disable_key(KeyId=key_id)
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"key state after DisableKey is {state!r}, expected 'Disabled'"

    name = ctx.unique_name("sim2real-xsvc-disabledkey-")
    value = f"payload-for-{name}"
    ctx.on_cleanup(lambda n=name: _secret_gone(sm, n))

    def create():
        return sm.create_secret(
            Name=name,
            KmsKeyId=key_arn,
            SecretString=value,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    got = _refusal(create)
    assert got == ("InvalidParameterException", _DISABLED), (
        f"CreateSecret under the disabled key answered {got!r}"
    )

    absent = _refusal(lambda: sm.describe_secret(SecretId=name))
    assert absent == (
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret.",
    ), f"after the refused create, DescribeSecret answered {absent!r}"

    kms.enable_key(KeyId=key_id)
    created = _after_enable(create)
    assert created["Name"] == name, f"CreateSecret returned name {created['Name']!r}, expected {name!r}"

    read = sm.get_secret_value(SecretId=name)
    assert read["SecretString"] == value, (
        f"the secret read back {read['SecretString']!r}, expected {value!r}"
    )
    described = sm.describe_secret(SecretId=name)
    assert described.get("KmsKeyId") == key_arn, (
        f"DescribeSecret KmsKeyId is {described.get('KmsKeyId')!r}, expected the key ARN that was passed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
