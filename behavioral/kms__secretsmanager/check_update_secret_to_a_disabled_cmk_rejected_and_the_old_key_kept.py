"""update-secret-to-a-disabled-cmk-rejected-and-the-old-key-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-secret-to-a-disabled-cmk-rejected-and-the-old-key-kept"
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


def _new_key(ctx, kms, purpose: str) -> tuple[str, str]:
    """A symmetric key of the check's own, retired last; returns ``(key_id, arn)``."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _retire_key(kms, k))
    return meta["KeyId"], meta["Arn"]


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _secret_gone(sm, arn: str) -> None:
    """Force-delete the secret and wait until DescribeSecret answers not-found."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("secret still described 40s after a forced delete")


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
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """UpdateSecret that moves a secret to a disabled customer managed key is refused, and the secret
    keeps its key and value; once that key is enabled the identical update re-keys it.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_UpdateSecret.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")

    _, first_arn = _new_key(ctx, kms, "key the secret starts under")
    second_id, second_arn = _new_key(ctx, kms, "key the secret is moved to")
    kms.disable_key(KeyId=second_id)
    state = kms.describe_key(KeyId=second_id)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"target key state after DisableKey is {state!r}, expected 'Disabled'"

    name = ctx.unique_name("sim2real-xsvc-rekey-")
    value = f"value-of-{name}"
    arn = sm.create_secret(
        Name=name,
        KmsKeyId=first_arn,
        SecretString=value,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda a=arn: _secret_gone(sm, a))

    def rekey():
        return sm.update_secret(SecretId=arn, KmsKeyId=second_arn)

    got = _refusal(rekey)
    assert got == ("InvalidParameterException", _DISABLED), (
        f"UpdateSecret to the disabled key answered {got!r}"
    )

    kept = sm.describe_secret(SecretId=arn)
    assert kept.get("KmsKeyId") == first_arn, (
        f"after the refused update KmsKeyId is {kept.get('KmsKeyId')!r}, expected the original key ARN"
    )
    current = sm.get_secret_value(SecretId=arn)["SecretString"]
    assert current == value, f"after the refused update the value is {current!r}, expected {value!r}"

    kms.enable_key(KeyId=second_id)
    _after_enable(rekey)

    moved = sm.describe_secret(SecretId=arn)
    assert moved.get("KmsKeyId") == second_arn, (
        f"after the accepted update KmsKeyId is {moved.get('KmsKeyId')!r}, expected the second key ARN"
    )
    stages = moved.get("VersionIdsToStages", {})
    assert sorted(s for v in stages.values() for s in v) == ["AWSCURRENT"], (
        f"re-keying without a new value should keep a single AWSCURRENT version, got {stages!r}"
    )
    reread = sm.get_secret_value(SecretId=arn)["SecretString"]
    assert reread == value, f"after re-keying the value is {reread!r}, expected {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
