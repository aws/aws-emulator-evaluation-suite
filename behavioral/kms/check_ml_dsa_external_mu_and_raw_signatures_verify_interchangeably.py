"""ml-dsa-external-mu-and-raw-signatures-verify-interchangeably."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-dsa-external-mu-and-raw-signatures-verify-interchangeably"
GROUP = "signing"
SERVICES = ["kms"]

_ALG = "ML_DSA_SHAKE_256"
# FIPS 204 sizes for ML-DSA-65: encoded public key and signature, in bytes.
_PK_BYTES = 1952
_SIG_BYTES = 3309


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


def _der_item(buf: bytes, at: int) -> tuple:
    """(tag, content start, content end) of the DER element starting at ``at``."""
    tag, first = buf[at], buf[at + 1]
    if first < 0x80:
        return tag, at + 2, at + 2 + first
    width = first & 0x7F
    size = int.from_bytes(buf[at + 2:at + 2 + width], "big")
    return tag, at + 2 + width, at + 2 + width + size


def _raw_public_key(spki: bytes) -> bytes:
    """The encoded key inside a SubjectPublicKeyInfo: the BIT STRING after the algorithm."""
    tag, start, end = _der_item(spki, 0)
    assert tag == 0x30 and end == len(spki), f"public key is not one DER SEQUENCE (tag {tag:#x})"
    _, _, alg_end = _der_item(spki, start)
    tag, bits_start, bits_end = _der_item(spki, alg_end)
    assert tag == 0x03 and spki[bits_start] == 0, f"no whole-byte BIT STRING (tag {tag:#x})"
    return spki[bits_start + 1:bits_end]


def _mu(public_key: bytes, message: bytes) -> bytes:
    """FIPS 204 message representative with an empty context: H(H(pk) || 0 || 0 || M)."""
    tr = hashlib.shake_256(public_key).digest(64)
    return hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)


def _verify_refusal(kms, **params) -> tuple:
    """(code, message) of a Verify expected to fail; an accepted signature raises."""
    try:
        result = kms.verify(**params)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"Verify accepted the signature: {result.get('SignatureValid')!r}")


_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(ctx, meta: dict) -> str:
    """The new key's id, asserted to be a key UUID inside an ARN of this region and account."""
    key_id = meta["KeyId"]
    assert _KEY_ID.fullmatch(key_id), f"CreateKey returned key id {key_id!r}"
    arn_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}"
    assert re.fullmatch(arn_form, meta["Arn"]), f"CreateKey returned key ARN {meta['Arn']!r}"
    return key_id


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ML-DSA signature made over a locally computed external mu verifies as a RAW signature
    of the message, and a RAW signature verifies against that mu; a mu of another message fails.
    """
    kms = ctx.client("kms")
    key = kms.create_key(
        KeySpec="ML_DSA_65", KeyUsage="SIGN_VERIFY",
        Description=ctx.unique_name("sim2real-mldsa-mu-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_retire(kms, key["KeyId"]))
    key_id = _shaped(ctx, key)
    _await_key(kms, key_id)

    published = kms.get_public_key(KeyId=key_id)
    assert published["SigningAlgorithms"] == [_ALG], (
        f"ML_DSA_65 key lists signing algorithms {published['SigningAlgorithms']!r}"
    )
    public_key = _raw_public_key(published["PublicKey"])
    assert len(public_key) == _PK_BYTES, f"ML-DSA-65 public key is {len(public_key)} bytes"

    message = b"ledger entry 0042: transfer approved by the reviewing party"
    mu = _mu(public_key, message)

    from_mu = kms.sign(KeyId=key_id, Message=mu, MessageType="EXTERNAL_MU", SigningAlgorithm=_ALG)
    assert len(from_mu["Signature"]) == _SIG_BYTES, (
        f"signature over the external mu is {len(from_mu['Signature'])} bytes"
    )
    as_raw = kms.verify(
        KeyId=key_id, Message=message, MessageType="RAW",
        Signature=from_mu["Signature"], SigningAlgorithm=_ALG,
    )
    assert as_raw["SignatureValid"] is True, (
        f"the external-mu signature checked as a RAW message gave {as_raw['SignatureValid']!r}"
    )

    from_raw = kms.sign(KeyId=key_id, Message=message, MessageType="RAW", SigningAlgorithm=_ALG)
    as_mu = kms.verify(
        KeyId=key_id, Message=mu, MessageType="EXTERNAL_MU",
        Signature=from_raw["Signature"], SigningAlgorithm=_ALG,
    )
    assert as_mu["SignatureValid"] is True, (
        f"the RAW signature checked against its external mu gave {as_mu['SignatureValid']!r}"
    )

    other_mu = _mu(public_key, message + b".")
    got = _verify_refusal(
        kms, KeyId=key_id, Message=other_mu, MessageType="EXTERNAL_MU",
        Signature=from_raw["Signature"], SigningAlgorithm=_ALG,
    )
    want = ("KMSInvalidSignatureException", "")
    assert got == want, f"a mu of a different message: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
