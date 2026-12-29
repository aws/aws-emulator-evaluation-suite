"""create-key-without-key-spec-is-a-symmetric-encryption-key."""
from __future__ import annotations

import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-without-key-spec-is-a-symmetric-encryption-key"
GROUP = "key_specs"
SERVICES = ["kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _schedule_deletion(kms, key_id: str):
    """Schedule the key for deletion in 7 days; an already pending key counts only once read so."""

    def undo() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state == "PendingDeletion":
                    return
            raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A key created with no KeySpec or KeyUsage is a symmetric encryption key: it encrypts,
    decrypts and wraps data keys, supports rotation, and refuses GetPublicKey and Sign.
    """
    kms = ctx.client("kms")
    created = kms.create_key(
        Description=ctx.unique_name("sim2real-nospec-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = created["KeyId"]
    ctx.on_cleanup(_schedule_deletion(kms, key_id))
    key_arn = created["Arn"]
    assert re.fullmatch(_UUID, key_id), f"KeyId is not a key id: {key_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", key_arn
    ), f"Arn does not name the new key in this account and Region: {key_arn!r}"

    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    seen = {k: meta.get(k) for k in ("KeySpec", "KeyUsage", "Origin", "EncryptionAlgorithms")}
    assert seen == {
        "KeySpec": "SYMMETRIC_DEFAULT",
        "KeyUsage": "ENCRYPT_DECRYPT",
        "Origin": "AWS_KMS",
        "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"],
    }, f"a key created without a key spec described as {seen!r}"
    assert "SigningAlgorithms" not in meta, f"symmetric key lists signing algorithms: {meta!r}"

    plaintext = os.urandom(48)
    context = {"purpose": CHECK}
    enc = kms.encrypt(KeyId=key_id, Plaintext=plaintext, EncryptionContext=context)
    assert enc["EncryptionAlgorithm"] == "SYMMETRIC_DEFAULT", f"Encrypt used {enc['EncryptionAlgorithm']!r}"
    assert enc["CiphertextBlob"] != plaintext, "Encrypt returned the plaintext unchanged"
    # A symmetric ciphertext names its key, so Decrypt needs no KeyId.
    dec = kms.decrypt(CiphertextBlob=enc["CiphertextBlob"], EncryptionContext=context)
    assert dec["Plaintext"] == plaintext, "Decrypt did not return the bytes that were encrypted"
    assert dec["KeyId"] == key_arn, f"Decrypt named key {dec['KeyId']!r}, not the key that encrypted"

    data_key = kms.generate_data_key(KeyId=key_id, KeySpec="AES_256")
    assert len(data_key["Plaintext"]) == 32, f"AES_256 data key has {len(data_key['Plaintext'])} bytes"
    unwrapped = kms.decrypt(CiphertextBlob=data_key["CiphertextBlob"])["Plaintext"]
    assert unwrapped == data_key["Plaintext"], "the wrapped data key does not decrypt to its plaintext"

    kms.enable_key_rotation(KeyId=key_id)
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60))
    # The rotation flag may read false for a moment after EnableKeyRotation returns.
    while not kms.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"]:
        if time.monotonic() > deadline:
            raise AssertionError("GetKeyRotationStatus never read KeyRotationEnabled true after enabling")
        time.sleep(2)

    got = _refusal(lambda: kms.get_public_key(KeyId=key_id))
    # AWS sends this refusal with an empty message.
    assert got == ("UnsupportedOperationException", ""), f"GetPublicKey on a symmetric key: {got!r}"
    got = _refusal(
        lambda: kms.sign(KeyId=key_id, Message=b"sim2real", SigningAlgorithm="ECDSA_SHA_256")
    )
    assert got == (
        "InvalidKeyUsageException",
        f"{key_arn} key usage is ENCRYPT_DECRYPT which is not valid for Sign.",
    ), f"Sign with a symmetric key: {got!r}"

    after = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert (after["KeyState"], after["KeySpec"]) == ("Enabled", "SYMMETRIC_DEFAULT"), (
        f"the refused calls changed the key: {after['KeyState']!r} {after['KeySpec']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
