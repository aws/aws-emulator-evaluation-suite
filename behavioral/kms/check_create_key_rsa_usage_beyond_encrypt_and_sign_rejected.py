"""create-key-rsa-usage-beyond-encrypt-and-sign-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = "create-key-rsa-usage-beyond-encrypt-and-sign-rejected"
GROUP = "key-usage"
SERVICES = ["kms"]

_SPEC = "RSA_3072"
_REFUSED_USAGES = ("GENERATE_VERIFY_MAC", "KEY_AGREEMENT", "ENCAPSULATE_DECAPSULATE")


def _retire(kms, key_id: str):
    """Schedule ``key_id`` for deletion; a key already gone is accepted."""

    def undo() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _await_key(kms, key_id: str) -> dict:
    """DescribeKey, retrying the not-found answer a just-created key can give for a moment."""
    for attempt in range(8):
        try:
            return kms.describe_key(KeyId=key_id)["KeyMetadata"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))
    raise AssertionError("DescribeKey kept answering NotFoundException for a new key")


def _refusal(kms, **params) -> tuple:
    """(code, message) of a CreateKey expected to fail; an accepted key is retired, then raises."""
    try:
        made = kms.create_key(**params)["KeyMetadata"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _retire(kms, made["KeyId"])()
    raise AssertionError(f"CreateKey accepted {params!r} and made key state {made['KeyState']!r}")


def _key_ids(kms) -> set:
    found = set()
    for page in kms.get_paginator("list_keys").paginate(PaginationConfig={"PageSize": 1000}):
        found.update(k["KeyId"] for k in page["Keys"])
    return found


_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(ctx, meta: dict) -> str:
    """The new key's id, asserted to be a key UUID inside an ARN of this region and account."""
    key_id = meta["KeyId"]
    assert _KEY_ID.fullmatch(key_id), f"CreateKey returned key id {key_id!r}"
    arn_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}"
    assert re.fullmatch(arn_form, meta["Arn"]), f"CreateKey returned key ARN {meta['Arn']!r}"
    return key_id


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An RSA key pair takes KeyUsage ENCRYPT_DECRYPT or SIGN_VERIFY only: MAC, agreement and
    encapsulation usages are refused with ValidationException and create no key, while each
    accepted usage works end to end against its locally held public key.
    """
    kms = ctx.client("kms")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    enc = kms.create_key(
        KeySpec=_SPEC, KeyUsage="ENCRYPT_DECRYPT", Tags=tag,
        Description=ctx.unique_name("sim2real-rsa-enc-"),
    )["KeyMetadata"]
    ctx.on_cleanup(_retire(kms, enc["KeyId"]))
    _shaped(ctx, enc)
    sig = kms.create_key(
        KeySpec=_SPEC, KeyUsage="SIGN_VERIFY", Tags=tag,
        Description=ctx.unique_name("sim2real-rsa-sig-"),
    )["KeyMetadata"]
    ctx.on_cleanup(_retire(kms, sig["KeyId"]))
    assert _shaped(ctx, sig) != enc["KeyId"], "two CreateKey calls returned the same key id"

    enc_meta = _await_key(kms, enc["KeyId"])
    assert (enc_meta["KeySpec"], enc_meta["KeyUsage"]) == (_SPEC, "ENCRYPT_DECRYPT"), (
        f"encryption key described as {(enc_meta['KeySpec'], enc_meta['KeyUsage'])!r}"
    )
    assert "SigningAlgorithms" not in enc_meta, (
        f"an ENCRYPT_DECRYPT RSA key advertised signing algorithms {enc_meta['SigningAlgorithms']!r}"
    )

    # Encrypt outside KMS with the downloaded public key; only the key's private half decrypts it.
    enc_pub = serialization.load_der_public_key(kms.get_public_key(KeyId=enc["KeyId"])["PublicKey"])
    secret = b"rsa key usage boundary payload"
    blob = enc_pub.encrypt(
        secret,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    opened = kms.decrypt(
        KeyId=enc["KeyId"], CiphertextBlob=blob, EncryptionAlgorithm="RSAES_OAEP_SHA_256"
    )["Plaintext"]
    assert opened == secret, f"KMS decrypted the locally sealed blob to {opened!r}"

    sig_meta = _await_key(kms, sig["KeyId"])
    assert (sig_meta["KeySpec"], sig_meta["KeyUsage"]) == (_SPEC, "SIGN_VERIFY"), (
        f"signing key described as {(sig_meta['KeySpec'], sig_meta['KeyUsage'])!r}"
    )
    assert "EncryptionAlgorithms" not in sig_meta, (
        f"a SIGN_VERIFY RSA key advertised encryption algorithms {sig_meta['EncryptionAlgorithms']!r}"
    )
    message = b"statement signed under an rsa signing key"
    signature = kms.sign(
        KeyId=sig["KeyId"], Message=message, MessageType="RAW",
        SigningAlgorithm="RSASSA_PSS_SHA_256",
    )["Signature"]
    sig_pub = serialization.load_der_public_key(kms.get_public_key(KeyId=sig["KeyId"])["PublicKey"])
    try:
        sig_pub.verify(
            signature, message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256(),
        )
    except InvalidSignature:
        raise AssertionError(
            f"a {len(signature)}-byte PSS signature from KMS fails against the key's public half"
        ) from None

    before = _key_ids(kms)
    refused_descriptions = set()
    for usage in _REFUSED_USAGES:
        description = ctx.unique_name("sim2real-rsa-refused-")
        refused_descriptions.add(description)
        got = _refusal(kms, KeySpec=_SPEC, KeyUsage=usage, Tags=tag, Description=description)
        want = ("ValidationException", f"KeyUsage {usage} is not compatible with KeySpec {_SPEC}")
        assert got == want, f"CreateKey {_SPEC} with KeyUsage {usage}: expected {want!r}, got {got!r}"

    fresh = _key_ids(kms) - before
    leaked = [
        k for k in sorted(fresh)
        if kms.describe_key(KeyId=k)["KeyMetadata"].get("Description") in refused_descriptions
    ]
    assert leaked == [], f"{len(leaked)} key(s) carry a refused CreateKey's description"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
