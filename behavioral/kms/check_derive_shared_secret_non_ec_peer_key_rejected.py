"""derive-shared-secret-non-ec-peer-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from behavioral_harness import tags

CHECK = "derive-shared-secret-non-ec-peer-key-rejected"
GROUP = "key-agreement"
SERVICES = ["kms"]

_SPKI = serialization.PublicFormat.SubjectPublicKeyInfo


def _code_and_message(fn) -> tuple[str, str]:
    """What ``fn`` is refused with; an accepted call raises instead of returning."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected DeriveSharedSecret to refuse, it answered {sorted(reply)!r}")


def _pending_delete(kms, key_id: str) -> None:
    """Schedule the key's deletion (7 days); an existing schedule is accepted after a read."""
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeriveSharedSecret refuses, with ValidationException, an RSA SubjectPublicKeyInfo and the
    bare X9.62 point without its SPKI wrapper; the SPKI of that same point derives the local secret.
    """
    kms = ctx.client("kms")
    key_id = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="KEY_AGREEMENT",
        Description=ctx.unique_name("sim2real-behav-ecdh-nonec-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _pending_delete(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId that is not a key-id UUID ({len(key_id)} chars)"
    )

    kms_public = serialization.load_der_public_key(_public_key_when_visible(kms, key_id)["PublicKey"])
    assert isinstance(kms_public, ec.EllipticCurvePublicKey), type(kms_public).__name__

    peer_private = ec.generate_private_key(ec.SECP256R1())
    peer = peer_private.public_key()
    peer_spki = peer.public_bytes(serialization.Encoding.DER, _SPKI)
    raw_point = peer.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    assert peer_spki.endswith(raw_point) and len(raw_point) == 65, len(raw_point)
    rsa_spki = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        serialization.Encoding.DER, _SPKI
    )

    for label, blob in (("an RSA-2048 SPKI", rsa_spki), ("a bare uncompressed point", raw_point)):
        got = _code_and_message(
            lambda b=blob: kms.derive_shared_secret(
                KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=b
            )
        )
        # AWS sends this refusal with no message text.
        assert got == ("ValidationException", ""), (
            f"{label} as the peer key gave {got!r}, expected ('ValidationException', '')"
        )

    # Control: the same point, wrapped as the SPKI the operation documents.
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert meta["KeyState"] == "Enabled", meta["KeyState"]
    secret = kms.derive_shared_secret(
        KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=peer_spki
    )["SharedSecret"]
    assert secret == peer_private.exchange(ec.ECDH(), kms_public), (
        f"the SPKI-wrapped point's secret ({len(secret)} bytes) differs from the local agreement"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
