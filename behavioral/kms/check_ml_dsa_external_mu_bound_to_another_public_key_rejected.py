"""ml-dsa-external-mu-bound-to-another-public-key-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-dsa-external-mu-bound-to-another-public-key-rejected"
GROUP = "signing"
SERVICES = ["kms"]

_ALG = "ML_DSA_SHAKE_256"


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


def _length_at(der: bytes, i: int) -> tuple:
    """(content offset, content length) for the DER element whose tag byte is at ``i``."""
    if der[i + 1] < 0x80:
        return i + 2, der[i + 1]
    n = der[i + 1] & 0x7F
    return i + 2 + n, int.from_bytes(der[i + 2:i + 2 + n], "big")


def _encoded_key(der: bytes) -> bytes:
    """The ML-DSA public key carried in a SubjectPublicKeyInfo's BIT STRING."""
    seq_body, _ = _length_at(der, 0)
    alg_body, alg_len = _length_at(der, seq_body)
    bits_at = alg_body + alg_len
    assert der[bits_at] == 0x03, f"element after the algorithm has tag {der[bits_at]:#x}"
    body, size = _length_at(der, bits_at)
    return der[body + 1:body + size]


def _mu_for(key: bytes, message: bytes) -> bytes:
    """External mu of ``message`` under public key ``key``, empty context string."""
    tr = hashlib.shake_256(key).digest(64)
    return hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)


_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(ctx, meta: dict) -> str:
    """The new key's id, asserted to be a key UUID inside an ARN of this region and account."""
    key_id = meta["KeyId"]
    assert _KEY_ID.fullmatch(key_id), f"CreateKey returned key id {key_id!r}"
    arn_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}"
    assert re.fullmatch(arn_form, meta["Arn"]), f"CreateKey returned key ARN {meta['Arn']!r}"
    return key_id


def _create(ctx, kms, label: str) -> str:
    meta = kms.create_key(
        KeySpec="ML_DSA_65", KeyUsage="SIGN_VERIFY",
        Description=ctx.unique_name(f"sim2real-mldsa-{label}-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_retire(kms, meta["KeyId"]))
    key_id = _shaped(ctx, meta)
    _await_key(kms, key_id)
    return key_id


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The external mu binds the signer's public key: a signature over a mu built from another
    key's public key fails RAW verification of the message with KMSInvalidSignatureException,
    while the mu built from the signer's own public key verifies.
    """
    kms = ctx.client("kms")
    signer = _create(ctx, kms, "signer")
    other = _create(ctx, kms, "other")
    assert signer != other, f"two CreateKey calls returned the same key id {signer!r}"
    signer_pk = _encoded_key(kms.get_public_key(KeyId=signer)["PublicKey"])
    other_pk = _encoded_key(kms.get_public_key(KeyId=other)["PublicKey"])
    assert signer_pk != other_pk, "two new ML-DSA keys published the same public key"

    message = b"purchase order 7781 released for shipment"

    own = kms.sign(
        KeyId=signer, Message=_mu_for(signer_pk, message), MessageType="EXTERNAL_MU",
        SigningAlgorithm=_ALG,
    )["Signature"]
    own_ok = kms.verify(
        KeyId=signer, Message=message, MessageType="RAW", Signature=own, SigningAlgorithm=_ALG
    )["SignatureValid"]
    assert own_ok is True, f"a signature over the signer's own mu verified as {own_ok!r}"

    foreign_mu = _mu_for(other_pk, message)
    foreign = kms.sign(
        KeyId=signer, Message=foreign_mu, MessageType="EXTERNAL_MU", SigningAlgorithm=_ALG
    )["Signature"]
    # KMS signs any 64-byte representative; the binding shows when the message is checked RAW.
    try:
        outcome = kms.verify(
            KeyId=signer, Message=message, MessageType="RAW",
            Signature=foreign, SigningAlgorithm=_ALG,
        )
    except ClientError as exc:
        outcome = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    want = ("KMSInvalidSignatureException", "")
    assert outcome == want, f"RAW check of a foreign-mu signature: expected {want!r}, got {outcome!r}"

    as_signed = kms.verify(
        KeyId=signer, Message=foreign_mu, MessageType="EXTERNAL_MU",
        Signature=foreign, SigningAlgorithm=_ALG,
    )["SignatureValid"]
    assert as_signed is True, f"the foreign-mu signature against the mu it signed: {as_signed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
