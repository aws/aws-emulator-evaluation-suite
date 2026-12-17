"""securestring-version-stays-on-its-key-after-alias-retarget."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securestring-version-stays-on-its-key-after-alias-retarget"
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


def _new_key(ctx, kms, label: str) -> str:
    """A symmetric customer managed key, scheduled for deletion at the end; returns its ARN."""
    meta = kms.create_key(
        Description=f"sim2real-xsvc {label}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, 
        _teardown(
            lambda kid=meta["KeyId"]: _schedule_key_deletion_checked(kms, KeyId=kid, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return meta["Arn"]


def _stored_key(kms, ssm, name: str, version: int) -> tuple[str, str]:
    """(KMS key ARN, plaintext) of one version's stored ciphertext, decrypted directly by KMS."""
    param = ssm.get_parameter(Name=f"{name}:{version}", WithDecryption=False)["Parameter"]
    out = kms.decrypt(
        CiphertextBlob=base64.b64decode(param["Value"]),
        EncryptionContext={"PARAMETER_ARN": param["ARN"]},
    )
    return out["KeyId"], out["Plaintext"].decode()


def _bounded_rewrite(ctx, write, stale, tries: int = 8):
    """Repeat ``write()`` while ``stale`` holds for its result, a bounded number of times, since an
    alias move reaches every KMS host eventually; returns the last result."""
    stop = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60.0))
    result = write()
    pause = 1.0
    for _ in range(tries - 1):
        if not stale(result) or time.monotonic() > stop:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
        result = write()
    return result


def _resolves_to(ctx, kms, alias: str, key_arn: str) -> str:
    """Poll DescribeKey on the alias until three reads in a row name ``key_arn``; returns the last."""
    deadline = time.monotonic() + max(30.0, min(300.0, (ctx.time_left() or 300.0) - 60.0))
    streak, seen = 0, ""
    while streak < 3 and time.monotonic() < deadline:
        seen = kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
        streak = streak + 1 if seen == key_arn else 0
        if streak < 3:
            time.sleep(2)
    return seen


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A SecureString written through an alias stays encrypted under the key the alias named then;
    retargeting the alias moves only later versions to the new key, and both versions decrypt.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/alias-manage.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")

    first_key = _new_key(ctx, kms, "first key")
    second_key = _new_key(ctx, kms, "second key")
    assert first_key != second_key, f"two CreateKey calls returned one key {first_key!r}"

    alias = "alias/" + ctx.unique_name("sim2real-xsvc-retarget-")
    kms.create_alias(AliasName=alias, TargetKeyId=first_key)
    _on_cleanup(ctx, _teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    name = ctx.unique_name("sim2real-xsvc-ss-")
    ssm.put_parameter(Name=name, Value="value-one", Type="SecureString", KeyId=alias,
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    _on_cleanup(ctx, 
        _teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound")
    )

    v1_key, v1_plain = _stored_key(kms, ssm, name, 1)
    assert (v1_key, v1_plain) == (first_key, "value-one"), (
        f"version 1 decrypted under {v1_key!r} to {v1_plain!r}; expected the alias's key "
        f"{first_key!r} and 'value-one'"
    )

    kms.update_alias(AliasName=alias, TargetKeyId=second_key)
    # An alias change reaches every KMS host eventually, not at once.
    moved = _resolves_to(ctx, kms, alias, second_key)
    assert moved == second_key, f"the alias resolves to {moved!r} after UpdateAlias, not {second_key!r}"

    still = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert (still["Version"], still["Value"]) == (1, "value-one"), (
        f"after the alias moved, GetParameter WithDecryption returned version {still['Version']!r} "
        f"value {still['Value']!r}; expected version 1 'value-one'"
    )
    v1_key_after, _ = _stored_key(kms, ssm, name, 1)
    assert v1_key_after == first_key, (
        f"version 1 is now bound to {v1_key_after!r}; retargeting the alias must leave it under "
        f"{first_key!r}"
    )

    def write_two() -> tuple[int, str, str]:
        """Overwrite through the alias; (version, its key, its plaintext) read back from KMS."""
        version = ssm.put_parameter(
            Name=name, Value="value-two", Type="SecureString", KeyId=alias, Overwrite=True
        )["Version"]
        return (version, *_stored_key(kms, ssm, name, version))

    # A write served by a host still holding the old alias target binds to the first key.
    latest, v2_key, v2_plain = _bounded_rewrite(ctx, write_two, lambda got: got[1] == first_key)
    assert latest >= 2 and (v2_key, v2_plain) == (second_key, "value-two"), (
        f"the latest overwrite is version {latest!r}, decrypted under {v2_key!r} to {v2_plain!r}; "
        f"expected a version after 1 under the retargeted key {second_key!r} and 'value-two'"
    )

    history = {
        h["Version"]: h["Value"]
        for page in ssm.get_paginator("get_parameter_history").paginate(
            Name=name, WithDecryption=True
        )
        for h in page["Parameters"]
    }
    want = {1: "value-one", **{v: "value-two" for v in range(2, latest + 1)}}
    assert history == want, (
        f"decrypted history was {history!r}; each version must decrypt under its own key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
