"""external-origin-ecc-key-signs-with-the-imported-private-key."""
from __future__ import annotations

import os
import time

from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding

from behavioral_harness import tags

CHECK = "external-origin-ecc-key-signs-with-the-imported-private-key"
GROUP = "key_import"
SERVICES = ["kms"]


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


def _wrap(material: bytes, wrapping_public_der: bytes) -> bytes:
    """RSA_AES_KEY_WRAP_SHA_256: an OAEP-SHA256-wrapped AES key followed by the padded key wrap."""
    public = serialization.load_der_public_key(wrapping_public_der)
    aes_key = os.urandom(32)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return public.encrypt(aes_key, oaep) + aes_key_wrap_with_padding(aes_key, material)


def _state(kms, key_id: str, want: str, ctx) -> dict:
    """Poll DescribeKey until KeyState is ``want``; raises on timeout."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60))
    while True:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
        if meta["KeyState"] == want:
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"KeyState stayed {meta['KeyState']!r}, never {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An EXTERNAL-origin ECC_NIST_P256 signing key waits in PendingImport until a P-256 private
    key is imported, then publishes that key's public half and signs with it.
    """
    kms = ctx.client("kms")
    created = kms.create_key(
        Description=ctx.unique_name("sim2real-ecc-import-"),
        KeySpec="ECC_NIST_P256",
        KeyUsage="SIGN_VERIFY",
        Origin="EXTERNAL",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = created["KeyId"]
    ctx.on_cleanup(_schedule_deletion(kms, key_id))
    key_arn = created["Arn"]
    shape = {k: created.get(k) for k in ("Origin", "KeySpec", "KeyUsage", "KeyState", "Enabled")}
    assert shape == {
        "Origin": "EXTERNAL",
        "KeySpec": "ECC_NIST_P256",
        "KeyUsage": "SIGN_VERIFY",
        "KeyState": "PendingImport",
        "Enabled": False,
    }, f"an EXTERNAL ECC key was created as {shape!r}"

    message = b"sim2real imported signing key " + os.urandom(16)
    got = _refusal(
        lambda: kms.sign(KeyId=key_id, Message=message, SigningAlgorithm="ECDSA_SHA_256")
    )
    assert got == ("KMSInvalidStateException", f"{key_arn} is pending import."), (
        f"Sign before any key material was imported: {got!r}"
    )

    local = ec.generate_private_key(ec.SECP256R1())
    material = local.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    params = kms.get_parameters_for_import(
        KeyId=key_id, WrappingAlgorithm="RSA_AES_KEY_WRAP_SHA_256", WrappingKeySpec="RSA_2048"
    )
    kms.import_key_material(
        KeyId=key_id,
        ImportToken=params["ImportToken"],
        EncryptedKeyMaterial=_wrap(material, params["PublicKey"]),
        ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE",
    )
    meta = _state(kms, key_id, "Enabled", ctx)
    assert meta["SigningAlgorithms"] == ["ECDSA_SHA_256"], f"signing algorithms: {meta['SigningAlgorithms']!r}"

    local_public = local.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    published = kms.get_public_key(KeyId=key_id)
    assert published["PublicKey"] == local_public, (
        "GetPublicKey is not the public half of the imported private key"
    )
    assert published["KeySpec"] == "ECC_NIST_P256", f"GetPublicKey KeySpec {published['KeySpec']!r}"

    signature = kms.sign(KeyId=key_id, Message=message, SigningAlgorithm="ECDSA_SHA_256")["Signature"]
    try:
        local.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise AssertionError("the KMS signature does not verify under the imported key's public half") from exc

    local_signature = local.sign(message, ec.ECDSA(hashes.SHA256()))
    verified = kms.verify(
        KeyId=key_id, Message=message, Signature=local_signature, SigningAlgorithm="ECDSA_SHA_256"
    )
    assert verified["SignatureValid"] is True, f"KMS refused a signature the local key made: {verified!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
