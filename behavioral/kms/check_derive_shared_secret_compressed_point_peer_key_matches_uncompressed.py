"""derive-shared-secret-compressed-point-peer-key-matches-uncompressed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "derive-shared-secret-compressed-point-peer-key-matches-uncompressed"
GROUP = "key-agreement"
SERVICES = ["kms"]

# AlgorithmIdentifier SEQUENCE { id-ecPublicKey, prime256v1 } (RFC 5480).
_P256_ALGORITHM = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")


def _der_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


def _compressed_spki(public_key) -> bytes:
    """SubjectPublicKeyInfo carrying the SEC 1 compressed form (02/03 || X) of the point."""
    point = public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    bit_string = b"\x03" + _der_len(len(point) + 1) + b"\x00" + point
    body = _P256_ALGORITHM + bit_string
    return b"\x30" + _der_len(len(body)) + body


def _end_key(kms, key_id: str) -> None:
    """Schedule deletion in 7 days; tolerate only a key a read shows already pending deletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _public_key_when_visible(kms, key_id: str) -> dict:
    """GetPublicKey, retried while a new key is not yet visible (KMS eventual consistency)."""
    for attempt in range(7):
        try:
            return kms.get_public_key(KeyId=key_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        time.sleep(min(2.0, 0.25 * 2**attempt))
    return kms.get_public_key(KeyId=key_id)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeriveSharedSecret accepts a peer SPKI with a compressed P-256 point and derives the
    same secret as from the uncompressed encoding, equal to the locally computed ECDH agreement.
    """
    kms = ctx.client("kms")
    key_id = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="KEY_AGREEMENT",
        Description=ctx.unique_name("sim2real-behav-ecdh-compressed-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _end_key(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId that is not a key-id UUID ({len(key_id)} chars)"
    )

    kms_public = serialization.load_der_public_key(_public_key_when_visible(kms, key_id)["PublicKey"])
    assert isinstance(kms_public, ec.EllipticCurvePublicKey), type(kms_public).__name__

    peer = ec.generate_private_key(ec.SECP256R1())
    uncompressed = peer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    compressed = _compressed_spki(peer.public_key())
    # Both encodings name the same point: the local parser reads the compressed one back to it.
    assert serialization.load_der_public_key(compressed).public_numbers() == (
        peer.public_key().public_numbers()
    ), "the compressed SPKI does not decode to the peer's point"
    assert len(compressed) < len(uncompressed), (len(compressed), len(uncompressed))

    expected = peer.exchange(ec.ECDH(), kms_public)
    from_uncompressed = kms.derive_shared_secret(
        KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=uncompressed
    )["SharedSecret"]
    from_compressed = kms.derive_shared_secret(
        KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=compressed
    )["SharedSecret"]

    assert from_uncompressed == expected, (
        "the uncompressed peer key's secret differs from the locally computed agreement"
    )
    assert from_compressed == expected, (
        f"the compressed peer key's secret ({len(from_compressed)} bytes) differs from the "
        "locally computed agreement for the same point"
    )

    # A different peer yields a different secret, so equality above is about the point.
    stranger = ec.generate_private_key(ec.SECP256R1())
    other = kms.derive_shared_secret(
        KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=_compressed_spki(stranger.public_key())
    )["SharedSecret"]
    assert other == stranger.exchange(ec.ECDH(), kms_public), (
        "a second compressed peer key's secret differs from its local agreement"
    )
    assert other != expected, "two different peer points derived the same secret"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
