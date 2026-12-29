"""derive-shared-secret-peer-key-on-another-curve-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "derive-shared-secret-peer-key-on-another-curve-rejected"
GROUP = "key-agreement"
SERVICES = ["kms"]


def _spki_der(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion is confirmed by a read."""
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
    """DeriveSharedSecret on a P-256 key refuses peer keys on P-384 and secp256k1 with
    ValidationException, while a P-256 peer derives the secret ECDH computes locally.
    """
    kms = ctx.client("kms")
    key_id = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="KEY_AGREEMENT",
        Description=ctx.unique_name("sim2real-behav-ecdh-curve-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId that is not a key-id UUID ({len(key_id)} chars)"
    )

    kms_public = serialization.load_der_public_key(_public_key_when_visible(kms, key_id)["PublicKey"])
    assert isinstance(kms_public, ec.EllipticCurvePublicKey), type(kms_public).__name__
    assert kms_public.curve.name == "secp256r1", kms_public.curve.name

    # Positive control: a peer on the key's own curve.
    peer = ec.generate_private_key(ec.SECP256R1())
    derived = kms.derive_shared_secret(
        KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=_spki_der(peer.public_key())
    )
    expected = peer.exchange(ec.ECDH(), kms_public)
    assert derived["SharedSecret"] == expected, (
        f"the P-256 peer's secret from KMS ({len(derived['SharedSecret'])} bytes) differs from "
        f"the locally computed ECDH agreement ({len(expected)} bytes)"
    )
    assert derived["KeyAgreementAlgorithm"] == "ECDH", derived["KeyAgreementAlgorithm"]

    # One broken input each: the peer key lies on another curve than the KMS key.
    for label, curve in (("P-384", ec.SECP384R1()), ("secp256k1", ec.SECP256K1())):
        other = _spki_der(ec.generate_private_key(curve).public_key())
        got = _refusal(
            lambda der=other: kms.derive_shared_secret(
                KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=der
            )
        )
        # AWS sends this refusal with no message text.
        assert got == ("ValidationException", ""), (
            f"a {label} peer key against a P-256 key gave {got!r}, "
            "expected ('ValidationException', '')"
        )

    # The refusals left the key usable: the same P-256 peer still derives the same secret.
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert meta["KeyState"] == "Enabled", meta["KeyState"]
    again = kms.derive_shared_secret(
        KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=_spki_der(peer.public_key())
    )
    assert again["SharedSecret"] == expected, "the P-256 peer's secret changed after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
