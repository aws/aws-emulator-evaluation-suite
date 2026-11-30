"""generate-data-key-without-plaintext-disabled-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-data-key-without-plaintext-disabled-key-rejected"
GROUP = "key-state"
SERVICES = ["kms"]


def _until(probe, done, what: str, attempts: int = 10):
    """Re-run ``probe`` with backoff until ``done(result)``; raises after ``attempts`` reads."""
    delay = 0.5
    result = None
    for _ in range(attempts):
        result = probe()
        if done(result):
            return result
        time.sleep(delay)
        delay = min(delay * 2, 2.0)
    raise AssertionError(f"{what} never held; last observation {result!r}")


def _schedule_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _state_outcome(fn):
    """('ok', result) when ``fn`` succeeds, ('refused', (code, message)) when KMS refuses it."""
    try:
        return "ok", fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return "refused", (err["Code"], err.get("Message", ""))


def _assert_disabled_refusal(got, key_id: str, what: str) -> None:
    """The refusal is DisabledException whose message names the key and says it is disabled."""
    code, message = got
    assert code == "DisabledException", f"{what} on a disabled key gave code {code!r}"
    assert key_id in message and message.endswith(" is disabled."), (
        f"{what} on a disabled key gave message {message!r}, expected '<key ARN> is disabled.'"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A disabled key refuses GenerateDataKeyWithoutPlaintext with DisabledException naming the key,
    and opens no data key it wrapped earlier; re-enabled, it wraps and unwraps data keys again.
    """
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-behav-kms-gdkwp-off-")
    meta = kms.create_key(
        Description=name, KeyUsage="ENCRYPT_DECRYPT", KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": name}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_deletion(kms, k))

    context = {"purpose": "disabled-key-check"}
    before = kms.generate_data_key_without_plaintext(
        KeyId=key_id, KeySpec="AES_256", EncryptionContext=context)
    assert before["KeyId"] == key_arn, f"data key wrapped by {before['KeyId']!r}, not the new key"
    assert "Plaintext" not in before, "GenerateDataKeyWithoutPlaintext returned a plaintext copy"
    opened = kms.decrypt(CiphertextBlob=before["CiphertextBlob"], EncryptionContext=context)
    assert len(opened["Plaintext"]) == 32, (
        f"an AES_256 data key decrypted to {len(opened['Plaintext'])} bytes, expected 32"
    )

    kms.disable_key(KeyId=key_id)
    state = _until(lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
                   lambda s: s == "Disabled", "DescribeKey reporting Disabled")
    assert state == "Disabled", f"key state after DisableKey is {state!r}"

    def wrap():
        return kms.generate_data_key_without_plaintext(
            KeyId=key_id, KeySpec="AES_256", EncryptionContext=context)

    def unwrap():
        return kms.decrypt(CiphertextBlob=before["CiphertextBlob"], EncryptionContext=context)

    # KMS is eventually consistent: wait until the disabled state reaches each data-plane call.
    wrapped = _until(lambda: _state_outcome(wrap), lambda r: r[0] == "refused",
                     "GenerateDataKeyWithoutPlaintext refusing the disabled key")
    _assert_disabled_refusal(wrapped[1], key_id, "GenerateDataKeyWithoutPlaintext")
    unwrapped = _until(lambda: _state_outcome(unwrap), lambda r: r[0] == "refused",
                       "Decrypt refusing an earlier data key under the disabled key")
    _assert_disabled_refusal(unwrapped[1], key_id, "Decrypt of an earlier data key")

    kms.enable_key(KeyId=key_id)
    outcome = _until(lambda: _state_outcome(wrap), lambda r: r[0] == "ok",
                     "GenerateDataKeyWithoutPlaintext succeeding after EnableKey")
    after = outcome[1]
    assert after["KeyId"] == key_arn, f"re-enabled key wrapped under {after['KeyId']!r}"
    assert after["CiphertextBlob"] != before["CiphertextBlob"], (
        "two data key requests returned the same ciphertext"
    )
    reopened = _until(lambda: _state_outcome(unwrap), lambda r: r[0] == "ok",
                      "Decrypt succeeding after EnableKey")[1]
    assert reopened["Plaintext"] == opened["Plaintext"], (
        "the data key wrapped before the key was disabled decrypted to different bytes after re-enable"
    )
    fresh = kms.decrypt(CiphertextBlob=after["CiphertextBlob"], EncryptionContext=context)
    assert len(fresh["Plaintext"]) == 32 and fresh["Plaintext"] != opened["Plaintext"], (
        f"the new data key decrypted to {len(fresh['Plaintext'])} bytes or repeated the first key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
