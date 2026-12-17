"""derive-shared-secret-algorithm-outside-ecdh-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)

from behavioral_harness import tags

CHECK = "derive-shared-secret-algorithm-outside-ecdh-rejected"
GROUP = "key-agreement"
SERVICES = ["kms"]

# P-256 group order; a peer scalar must lie in [1, n-1].
_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """DeriveSharedSecret accepts only the algorithm name ECDH, exactly as spelled, refusing a
    lower-case or other name; with ECDH the secret it returns equals the one the peer computes.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_DeriveSharedSecret.html
    """
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-behav-kms-ecdh-")

    key = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="KEY_AGREEMENT",
        Description=name,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )
    key_id = key["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    algorithms = key["KeyMetadata"].get("KeyAgreementAlgorithms")
    assert algorithms == ["ECDH"], f"the key agreement key lists algorithms {algorithms!r}, expected ['ECDH']"

    scalar = int.from_bytes(hashlib.sha256(name.encode()).digest(), "big") % (_P256_ORDER - 1) + 1
    peer = ec.derive_private_key(scalar, ec.SECP256R1())
    peer_public = peer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    for refused in ("ecdh", "ECDH_COFACTOR"):
        got = _refusal(
            lambda a=refused: kms.derive_shared_secret(
                KeyId=key_id, KeyAgreementAlgorithm=a, PublicKey=peer_public
            )
        )
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{refused}' at 'keyAgreementAlgorithm' "
            "failed to satisfy constraint: Member must satisfy enum value set: [ECDH]",
        )
        assert got == want, f"algorithm {refused!r} was refused with {got!r}, expected {want!r}"

    derived = kms.derive_shared_secret(KeyId=key_id, KeyAgreementAlgorithm="ECDH", PublicKey=peer_public)
    assert derived["KeyAgreementAlgorithm"] == "ECDH", (
        f"the response names algorithm {derived.get('KeyAgreementAlgorithm')!r}, expected 'ECDH'"
    )
    kms_public = load_der_public_key(kms.get_public_key(KeyId=key_id)["PublicKey"])
    expected = peer.exchange(ec.ECDH(), kms_public)
    secret = derived["SharedSecret"]
    assert secret == expected, (
        f"KMS returned a {len(secret)}-byte secret that differs from the peer's {len(expected)}-byte ECDH secret"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
