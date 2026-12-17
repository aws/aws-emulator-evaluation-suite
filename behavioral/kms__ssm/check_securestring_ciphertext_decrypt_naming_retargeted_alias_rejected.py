"""securestring-ciphertext-decrypt-naming-retargeted-alias-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securestring-ciphertext-decrypt-naming-retargeted-alias-rejected"
GROUP = "parameter-store-encryption"
SERVICES = ["kms", "ssm"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _decrypt_outcome(kms, blob: bytes, context: dict, key: str) -> tuple[str, str]:
    """("ok", key ARN) when KMS decrypts ``blob`` naming ``key``, else the error (code, message)."""
    try:
        out = kms.decrypt(CiphertextBlob=blob, EncryptionContext=context, KeyId=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "ok", out["KeyId"]


def _settle(ctx, attempt, settled, tries: int = 8):
    """Call ``attempt()`` until ``settled`` accepts its result, a bounded number of times, since an
    alias move reaches every KMS host eventually; returns the last result."""
    stop = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60.0))
    result = attempt()
    pause = 1.0
    for _ in range(tries - 1):
        if settled(result) or time.monotonic() > stop:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
        result = attempt()
    return result


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        _schedule_key_deletion(kms, **kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _symmetric_key(ctx, kms, purpose: str) -> str:
    """Create a customer managed key whose deletion is scheduled last; return its ARN."""
    arn = kms.create_key(
        Description=f"sim2real-xsvc {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, 
        _teardown(
            lambda: _schedule_key_deletion_checked(kms, KeyId=arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return arn


def _wait_alias(ctx, kms, alias: str, want: str) -> str:
    """Read the alias's key until three consecutive reads agree on ``want``; return the last read."""
    deadline = time.monotonic() + max(30.0, min(300.0, (ctx.time_left() or 300.0) - 60.0))
    agreeing, last = 0, ""
    while time.monotonic() < deadline:
        last = kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
        agreeing = agreeing + 1 if last == want else 0
        if agreeing == 3:
            break
        time.sleep(2)
    return last


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A SecureString version's ciphertext names the key it was written under, not the alias: once
    the alias moves, KMS Decrypt naming the alias refuses it, while naming the original key works.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")

    original = _symmetric_key(ctx, kms, "original")
    replacement = _symmetric_key(ctx, kms, "replacement")
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-moved-")
    kms.create_alias(AliasName=alias, TargetKeyId=original)
    _on_cleanup(ctx, _teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    name = ctx.unique_name("sim2real-xsvc-secret-")
    ssm.put_parameter(Name=name, Value="written-first", Type="SecureString", KeyId=alias,
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    _on_cleanup(ctx, _teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    stored = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]
    blob = base64.b64decode(stored["Value"])
    context = {"PARAMETER_ARN": stored["ARN"]}

    before = kms.decrypt(CiphertextBlob=blob, EncryptionContext=context, KeyId=alias)
    assert (before["KeyId"], before["Plaintext"]) == (original, b"written-first"), (
        f"before the move, Decrypt naming the alias gave key {before['KeyId']!r} and "
        f"{before['Plaintext']!r}; expected {original!r} and b'written-first'"
    )

    kms.update_alias(AliasName=alias, TargetKeyId=replacement)
    resolved = _wait_alias(ctx, kms, alias, replacement)
    assert resolved == replacement, (
        f"the alias still resolves to {resolved!r}, not the replacement key {replacement!r}"
    )

    refused = _settle(
        ctx, lambda: _decrypt_outcome(kms, blob, context, alias), lambda got: got[0] != "ok"
    )
    expected = (
        "IncorrectKeyException",
        "The key ID in the request does not identify a CMK that can perform this operation.",
    )
    assert refused == expected, (
        f"Decrypt naming the moved alias for a version written under the original key gave "
        f"{refused!r}, expected {expected!r}"
    )

    by_key = kms.decrypt(CiphertextBlob=blob, EncryptionContext=context, KeyId=original)
    assert (by_key["KeyId"], by_key["Plaintext"]) == (original, b"written-first"), (
        f"Decrypt naming the original key gave {by_key['KeyId']!r} and {by_key['Plaintext']!r}"
    )

    served = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert (served["Version"], served["Value"]) == (1, "written-first"), (
        f"Parameter Store served version {served['Version']!r} as {served['Value']!r} after the "
        f"alias moved; expected version 1 'written-first'"
    )

    def overwrite() -> tuple[int, bytes, str]:
        """Write a new version through the alias; (version, ciphertext, key KMS decrypts it under)."""
        version = ssm.put_parameter(
            Name=name, Value="written-second", Type="SecureString", KeyId=alias, Overwrite=True
        )["Version"]
        stored = ssm.get_parameter(Name=f"{name}:{version}", WithDecryption=False)["Parameter"]
        newer = base64.b64decode(stored["Value"])
        return version, newer, kms.decrypt(CiphertextBlob=newer, EncryptionContext=context)["KeyId"]

    # A write served by a host still holding the old alias target binds to the original key.
    version, newer, bound = _settle(ctx, overwrite, lambda got: got[2] != original)
    assert version >= 2 and bound == replacement, (
        f"the latest write after the move is version {version!r} under {bound!r}; expected a "
        f"version after 1 under the replacement key {replacement!r}"
    )
    after = kms.decrypt(CiphertextBlob=newer, EncryptionContext=context, KeyId=alias)
    assert (after["KeyId"], after["Plaintext"]) == (replacement, b"written-second"), (
        f"version {version}, written after the move, decrypted naming the alias under "
        f"{after['KeyId']!r} to {after['Plaintext']!r}; expected {replacement!r} and b'written-second'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
