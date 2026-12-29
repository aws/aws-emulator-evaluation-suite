"""derive-shared-secret-p521-secret-keeps-its-full-field-width."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "derive-shared-secret-p521-secret-keeps-its-full-field-width"
GROUP = "key-agreement"
SERVICES = ["kms"]

# A P-521 field element is 521 bits, serialized in ceil(521 / 8) bytes (SEC 1, 2.3.5).
_P521_FIELD_BYTES = 66


def _schedule_end(kms, key_id: str) -> None:
    """Start the key's 7-day deletion window; an existing one is accepted after a read."""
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
    """An ECC_NIST_P521 KEY_AGREEMENT key derives, for each peer, the 66-byte secret that local ECDH
    computes, its leading byte kept even though the top 7 bits of a P-521 element are always zero.
    """
    kms = ctx.client("kms")
    key_id = kms.create_key(
        KeySpec="ECC_NIST_P521",
        KeyUsage="KEY_AGREEMENT",
        Description=ctx.unique_name("sim2real-behav-ecdh-p521-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_end(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"CreateKey returned a KeyId that is not a key-id UUID ({len(key_id)} chars)"
    )

    published = _public_key_when_visible(kms, key_id)
    assert published["KeySpec"] == "ECC_NIST_P521", published["KeySpec"]
    assert published["KeyUsage"] == "KEY_AGREEMENT", published["KeyUsage"]
    assert published["KeyAgreementAlgorithms"] == ["ECDH"], published["KeyAgreementAlgorithms"]
    kms_public = serialization.load_der_public_key(published["PublicKey"])
    assert isinstance(kms_public, ec.EllipticCurvePublicKey), type(kms_public).__name__
    assert kms_public.curve.name == "secp521r1", kms_public.curve.name

    secrets = set()
    for _ in range(3):
        peer = ec.generate_private_key(ec.SECP521R1())
        expected = peer.exchange(ec.ECDH(), kms_public)
        assert len(expected) == _P521_FIELD_BYTES, len(expected)
        got = kms.derive_shared_secret(
            KeyId=key_id,
            KeyAgreementAlgorithm="ECDH",
            PublicKey=peer.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )
        secret = got["SharedSecret"]
        assert len(secret) == _P521_FIELD_BYTES, (
            f"a P-521 shared secret must be {_P521_FIELD_BYTES} bytes, got {len(secret)}"
        )
        assert secret[0] in (0, 1), f"the secret's leading byte is {secret[0]:#04x}, above 521 bits"
        assert secret == expected, "KMS's P-521 secret differs from the locally computed agreement"
        assert got["KeyAgreementAlgorithm"] == "ECDH", got["KeyAgreementAlgorithm"]
        assert got["KeyOrigin"] == "AWS_KMS", got["KeyOrigin"]
        secrets.add(secret)
    assert len(secrets) == 3, "three independent peers did not yield three distinct secrets"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
