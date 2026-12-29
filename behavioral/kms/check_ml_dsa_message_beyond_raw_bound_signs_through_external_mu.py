"""ml-dsa-message-beyond-raw-bound-signs-through-external-mu."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-dsa-message-beyond-raw-bound-signs-through-external-mu"
GROUP = "signing"
SERVICES = ["kms"]

_ALG = "ML_DSA_SHAKE_256"
_RAW_LIMIT = 4096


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


def _spki_key_bits(spki: bytes) -> bytes:
    """The key bytes of a DER SubjectPublicKeyInfo (its trailing BIT STRING, unused-bits byte 0)."""
    def header(at: int) -> tuple:
        n = spki[at + 1]
        if n < 0x80:
            return spki[at], at + 2, at + 2 + n
        w = n & 0x7F
        return spki[at], at + 2 + w, at + 2 + w + int.from_bytes(spki[at + 2:at + 2 + w], "big")

    _, body, _ = header(0)
    _, _, after_alg = header(body)
    kind, bits, end = header(after_alg)
    assert kind == 0x03 and spki[bits] == 0, f"unexpected element {kind:#x} after the algorithm"
    return spki[bits + 1:end]


def _representative(key_bits: bytes, message: bytes) -> bytes:
    """External mu for the empty context: SHAKE256(SHAKE256(pk, 64) || 0x00 0x00 || M, 64)."""
    return hashlib.shake_256(hashlib.shake_256(key_bits).digest(64) + bytes(2) + message).digest(64)


def _refused(fn) -> tuple:
    """(code, message) of ``fn()``; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got keys {sorted(result)!r}")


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
    """ML-DSA signs a RAW message of at most 4096 bytes; a longer one is refused as RAW and is
    signed through its locally computed external mu, whose signature binds that exact message.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html
    """
    kms = ctx.client("kms")
    meta = kms.create_key(
        KeySpec="ML_DSA_44", KeyUsage="SIGN_VERIFY",
        Description=ctx.unique_name("sim2real-mldsa-big-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_retire(kms, meta["KeyId"]))
    key_id = _shaped(ctx, meta)
    _await_key(kms, key_id)
    key_bits = _spki_key_bits(kms.get_public_key(KeyId=key_id)["PublicKey"])

    at_limit = bytes((i * 7 + 3) % 251 for i in range(_RAW_LIMIT))
    raw_sig = kms.sign(
        KeyId=key_id, Message=at_limit, MessageType="RAW", SigningAlgorithm=_ALG
    )["Signature"]
    checked = kms.verify(
        KeyId=key_id, Message=_representative(key_bits, at_limit), MessageType="EXTERNAL_MU",
        Signature=raw_sig, SigningAlgorithm=_ALG,
    )["SignatureValid"]
    assert checked is True, f"a {_RAW_LIMIT}-byte RAW signature checked against its mu: {checked!r}"

    oversized = at_limit + b"!"
    got = _refused(lambda: kms.sign(
        KeyId=key_id, Message=oversized, MessageType="RAW", SigningAlgorithm=_ALG
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'message' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_RAW_LIMIT}",
    )
    assert got == want, f"a {len(oversized)}-byte RAW message: expected {want!r}, got {got!r}"

    mu = _representative(key_bits, oversized)
    mu_sig = kms.sign(
        KeyId=key_id, Message=mu, MessageType="EXTERNAL_MU", SigningAlgorithm=_ALG
    )["Signature"]
    valid = kms.verify(
        KeyId=key_id, Message=mu, MessageType="EXTERNAL_MU",
        Signature=mu_sig, SigningAlgorithm=_ALG,
    )["SignatureValid"]
    assert valid is True, f"the oversized message's mu signature verified as {valid!r}"

    altered = oversized[:-1] + b"?"
    got = _refused(lambda: kms.verify(
        KeyId=key_id, Message=_representative(key_bits, altered), MessageType="EXTERNAL_MU",
        Signature=mu_sig, SigningAlgorithm=_ALG,
    ))
    want = ("KMSInvalidSignatureException", "")
    assert got == want, f"the mu of a message differing in its last byte: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
