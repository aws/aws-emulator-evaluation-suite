"""securestring-under-a-key-pending-deletion-rejected-until-deletion-is-cancelled."""

from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securestring-under-a-key-pending-deletion-rejected-until-deletion-is-cancelled"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SECRET = "sim2real-pending-deletion-secret-value"
_STATE_WAIT_S = 60.0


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


def _error_of(fn) -> tuple[str, str]:
    """(code, leading sentence of the message) of a refused call; a success raises.

    The sentence ends before any parenthesised detail of the KMS call SSM relays.
    """
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "").split(" (", 1)[0]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(ctx, probe, done, what: str):
    """Poll probe() until done(result); bounded by the run's remaining time."""
    left = ctx.time_left()
    budget = _STATE_WAIT_S if left is None else max(2.0, min(_STATE_WAIT_S, left - 10.0))
    deadline = time.monotonic() + budget
    result = probe()
    while not done(result):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last {result!r}")
        time.sleep(2.0)
        result = probe()
    return result


def _kms_encrypt_outcome(kms, key_arn: str) -> str:
    """'ok' when KMS encrypts under the key, else the KMS error code."""
    try:
        kms.encrypt(KeyId=key_arn, Plaintext=b"probe")
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "ok"


def _retire_key(kms, key_arn: str) -> None:
    """Schedule the key's deletion unless it is already pending deletion."""
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7)


def _drop_parameter(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _new_key(ctx, kms, label: str) -> str:
    arn = kms.create_key(
        Description=f"sim2real {label} key for a SecureString",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=arn: _retire_key(kms, k))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutParameter refuses a SecureString under a KMS key pending deletion and writes nothing;
    once the deletion is cancelled and the key re-enabled, the identical write encrypts under it.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    prefix = "/" + ctx.unique_name("sim2real-xsvc-pend-del-")
    control_name = f"{prefix}/control"
    name = f"{prefix}/secret"

    # Positive control: an enabled twin key accepts the same kind of write.
    control_key = _new_key(ctx, kms, "control")
    _on_cleanup(ctx, lambda: _drop_parameter(ssm, control_name))
    put = ssm.put_parameter(Name=control_name, Value=_SECRET, Type="SecureString",
                            KeyId=control_key, Tags=_TAG)
    assert put["Version"] == 1, f"the control write must create version 1; got {put!r}"

    key = _new_key(ctx, kms, "pending-deletion")
    scheduled = _schedule_key_deletion(kms, KeyId=key, PendingWindowInDays=7)
    assert scheduled["KeyState"] == "PendingDeletion", (
        f"ScheduleKeyDeletion must leave the key PendingDeletion; got {scheduled['KeyState']!r}"
    )
    _until(ctx, lambda: _kms_encrypt_outcome(kms, key), lambda o: o != "ok",
           "KMS refusing Encrypt under the key pending deletion")

    _on_cleanup(ctx, lambda: _drop_parameter(ssm, name))
    refused = _error_of(lambda: ssm.put_parameter(
        Name=name, Value=_SECRET, Type="SecureString", KeyId=key, Tags=_TAG))
    expected = ("InvalidKeyId", f"{key} is pending deletion.")
    assert refused == expected, (
        f"PutParameter under a key pending deletion must be refused with {expected!r}; "
        f"got {refused!r}"
    )
    missing = _error_of(lambda: ssm.get_parameter(Name=name))
    assert missing == ("ParameterNotFound", ""), (
        f"the refused write must create no parameter; GetParameter answered {missing!r}"
    )

    cancelled = kms.cancel_key_deletion(KeyId=key)
    assert cancelled["KeyId"] == key, f"CancelKeyDeletion named {cancelled['KeyId']!r}"
    state = _until(ctx, lambda: kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"],
                   lambda s: s != "PendingDeletion", "the cancelled deletion reaching the key")
    assert state == "Disabled", f"a cancelled deletion must leave the key Disabled; got {state!r}"
    kms.enable_key(KeyId=key)
    _until(ctx, lambda: _kms_encrypt_outcome(kms, key), lambda o: o == "ok",
           "KMS encrypting under the re-enabled key")

    again = ssm.put_parameter(Name=name, Value=_SECRET, Type="SecureString", KeyId=key, Tags=_TAG)
    assert again["Version"] == 1, f"the restored write must create version 1; got {again!r}"
    plain = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert plain["Value"] == _SECRET, f"GetParameter decrypted {plain['Value']!r}"

    stored = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]
    assert stored["Value"] != _SECRET, "the stored value must be ciphertext, not the plaintext"
    opened = kms.decrypt(
        CiphertextBlob=base64.b64decode(stored["Value"]),
        EncryptionContext={"PARAMETER_ARN": stored["ARN"]},
    )
    assert opened["KeyId"] == key, (
        f"the stored ciphertext must be under the restored key; KMS reports another key "
        f"(same as control: {opened['KeyId'] == control_key!r})"
    )
    assert opened["Plaintext"].decode() == _SECRET, (
        f"KMS Decrypt of the stored ciphertext returned {opened['Plaintext']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
