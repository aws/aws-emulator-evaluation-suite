"""data-key-pair-without-plaintext-ignores-malformed-grant-token-under-key-policy."""
from __future__ import annotations

import importlib.util
import base64


from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "data-key-pair-without-plaintext-ignores-malformed-grant-token-under-key-policy"
GROUP = "grant-tokens"
SERVICES = ["kms"]

_CONTEXT = {"fleet": "edge", "device": "sensor-17"}


def _wrapped_matches_public(kms, pair: dict) -> bool:
    """Whether Decrypt unwraps the pair's private key to one whose public half is ``PublicKey``."""
    from cryptography.hazmat.primitives import serialization
    private_der = kms.decrypt(
        CiphertextBlob=pair["PrivateKeyCiphertextBlob"], EncryptionContext=_CONTEXT
    )["Plaintext"]
    public = serialization.load_der_private_key(private_der, password=None).public_key()
    return public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == pair["PublicKey"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When the key policy already authorizes the caller, GenerateDataKeyPairWithoutPlaintext does not
    refuse malformed grant tokens: each call still returns a fresh pair whose wrapped key unwraps.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/using-grant-token.html
    """
    missing = [m for m in ("cryptography",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    kms = ctx.client("kms")
    key_arn = kms.create_key(
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Description=ctx.unique_name("sim2real-pair-lenient-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    malformed = [
        "sim2real-this-is-not-a-grant-token",
        base64.b64encode(b"opaque bytes that no grant ever issued").decode(),
    ]
    publics = set()
    for tokens in ([], malformed[:1], malformed):
        pair = kms.generate_data_key_pair_without_plaintext(
            KeyId=key_arn, KeyPairSpec="ECC_NIST_P256", EncryptionContext=_CONTEXT,
            GrantTokens=tokens,
        )
        assert (pair["KeyId"], pair["KeyPairSpec"]) == (key_arn, "ECC_NIST_P256"), (
            f"with {len(tokens)} token(s) the pair reported {pair['KeyId']!r}/{pair['KeyPairSpec']!r}"
        )
        assert "PrivateKeyPlaintext" not in pair, "the without-plaintext call returned a plaintext key"
        assert _wrapped_matches_public(kms, pair), (
            f"with {len(tokens)} token(s) the wrapped private key does not match its public key"
        )
        publics.add(pair["PublicKey"])
    assert len(publics) == 3, f"three calls returned {len(publics)} distinct key pair(s), expected 3"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
