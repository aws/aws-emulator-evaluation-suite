"""ml-dsa-external-mu-with-nonempty-context-rejected-as-raw."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-dsa-external-mu-with-nonempty-context-rejected-as-raw"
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


def _public_key_bytes(spki: bytes) -> bytes:
    """Strip the SubjectPublicKeyInfo framing: walk SEQUENCE, skip the algorithm, read the bits."""
    pos = 0

    def take() -> tuple:
        nonlocal pos
        tag, first = spki[pos], spki[pos + 1]
        pos += 2
        size = first
        if first & 0x80:
            count = first & 0x7F
            size = int.from_bytes(spki[pos:pos + count], "big")
            pos += count
        return tag, size

    take()  # the outer SEQUENCE; its content starts here
    _, alg_size = take()
    pos += alg_size
    tag, size = take()
    assert tag == 0x03, f"expected the key BIT STRING, found tag {tag:#x}"
    return spki[pos + 1:pos + size]


def _mu(public_key: bytes, context: bytes, message: bytes) -> bytes:
    """FIPS 204 external mu for pure ML-DSA with the given context string."""
    prefix = bytes([0, len(context)]) + context
    return hashlib.shake_256(hashlib.shake_256(public_key).digest(64) + prefix + message).digest(64)


_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _shaped(ctx, meta: dict) -> str:
    """The new key's id, asserted to be a key UUID inside an ARN of this region and account."""
    key_id = meta["KeyId"]
    assert _KEY_ID.fullmatch(key_id), f"CreateKey returned key id {key_id!r}"
    arn_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}"
    assert re.fullmatch(arn_form, meta["Arn"]), f"CreateKey returned key ARN {meta['Arn']!r}"
    return key_id


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RAW ML-DSA Verify checks the message under the empty context string: a signature over a
    mu built with a non-empty context fails with KMSInvalidSignatureException, the empty one passes.
    """
    kms = ctx.client("kms")
    meta = kms.create_key(
        KeySpec="ML_DSA_87", KeyUsage="SIGN_VERIFY",
        Description=ctx.unique_name("sim2real-mldsa-ctx-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_retire(kms, meta["KeyId"]))
    key_id = _shaped(ctx, meta)
    _await_key(kms, key_id)
    pk = _public_key_bytes(kms.get_public_key(KeyId=key_id)["PublicKey"])
    message = b"firmware image manifest, build 2210"

    empty_sig = kms.sign(
        KeyId=key_id, Message=_mu(pk, b"", message), MessageType="EXTERNAL_MU",
        SigningAlgorithm=_ALG,
    )["Signature"]
    empty_ok = kms.verify(
        KeyId=key_id, Message=message, MessageType="RAW", Signature=empty_sig,
        SigningAlgorithm=_ALG,
    )["SignatureValid"]
    assert empty_ok is True, f"the empty-context mu signature verified RAW as {empty_ok!r}"

    labelled_mu = _mu(pk, b"firmware-v1", message)
    labelled_sig = kms.sign(
        KeyId=key_id, Message=labelled_mu, MessageType="EXTERNAL_MU", SigningAlgorithm=_ALG
    )["Signature"]
    try:
        verdict = kms.verify(
            KeyId=key_id, Message=message, MessageType="RAW", Signature=labelled_sig,
            SigningAlgorithm=_ALG,
        )
    except ClientError as exc:
        verdict = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    want = ("KMSInvalidSignatureException", "")
    assert verdict == want, f"RAW check of a context-labelled signature: expected {want!r}, got {verdict!r}"

    labelled_ok = kms.verify(
        KeyId=key_id, Message=labelled_mu, MessageType="EXTERNAL_MU", Signature=labelled_sig,
        SigningAlgorithm=_ALG,
    )["SignatureValid"]
    assert labelled_ok is True, f"the labelled signature against its own mu: {labelled_ok!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
