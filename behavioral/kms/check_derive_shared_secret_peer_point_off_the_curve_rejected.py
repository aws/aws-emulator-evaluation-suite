"""derive-shared-secret-peer-point-off-the-curve-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "derive-shared-secret-peer-point-off-the-curve-rejected"
GROUP = "key-agreement"
SERVICES = ["kms"]

# NIST P-256 domain parameters (FIPS 186-5, SP 800-186): y^2 = x^3 - 3x + b over GF(p).
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def _on_p256(x: int, y: int) -> bool:
    return (y * y - (x * x * x - 3 * x + _B)) % _P == 0


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when it is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(f"the call was accepted, answering keys {sorted(answer)!r}")


def _delete_key_later(kms, key_id: str) -> None:
    """Put the key in its 7-day deletion window; an already pending key is read back first."""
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
    """DeriveSharedSecret refuses a well-formed P-256 SPKI whose point is not on the curve with
    ValidationException; the same encoding with the genuine point derives the local ECDH secret.
    """
    kms = ctx.client("kms")
    key_id = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="KEY_AGREEMENT",
        Description=ctx.unique_name("sim2real-behav-ecdh-point-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _delete_key_later(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId that is not a key-id UUID ({len(key_id)} chars)"
    )

    kms_public = serialization.load_der_public_key(_public_key_when_visible(kms, key_id)["PublicKey"])
    assert isinstance(kms_public, ec.EllipticCurvePublicKey), type(kms_public).__name__

    peer = ec.generate_private_key(ec.SECP256R1())
    genuine = peer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    numbers = peer.public_key().public_numbers()
    # The SPKI ends in the uncompressed point 04 || X || Y, 32 bytes per coordinate.
    assert genuine[-65:] == b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")

    # Positive control: the genuine point.
    expected = peer.exchange(ec.ECDH(), kms_public)
    derived = kms.derive_shared_secret(KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=genuine)
    assert derived["SharedSecret"] == expected, (
        "KMS's secret for the genuine P-256 point differs from the locally computed agreement"
    )

    # The one broken thing: Y moved by one, same length, same algorithm identifier.
    moved_y = numbers.y ^ 1
    assert not _on_p256(numbers.x, moved_y), "the altered point unexpectedly lies on P-256"
    off_curve = genuine[:-32] + moved_y.to_bytes(32, "big")
    assert len(off_curve) == len(genuine)

    got = _refused(
        lambda: kms.derive_shared_secret(
            KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=off_curve
        )
    )
    # AWS sends this refusal with no message text.
    assert got == ("ValidationException", ""), (
        f"an off-curve P-256 point gave {got!r}, expected ('ValidationException', '')"
    )

    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"the key is {state!r} after the refused derivation"
    repeat = kms.derive_shared_secret(KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=genuine)
    assert repeat["SharedSecret"] == expected, "the genuine point's secret changed after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
