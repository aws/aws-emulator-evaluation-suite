"""derive-shared-secret-ignores-malformed-grant-token-under-key-policy."""
from __future__ import annotations


import importlib.util
from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "derive-shared-secret-ignores-malformed-grant-token-under-key-policy"
GROUP = "grant-tokens"
SERVICES = ["kms"]

_UNPARSEABLE_TOKEN = "sim2real-not-a-key-agreement-grant"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When the key policy already authorizes DeriveSharedSecret, an unparseable grant token is not
    refused: the call derives the same ECDH secret a local peer computes, as it does with no token.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/using-grant-token.html
    """
    missing = [m for m in ("cryptography",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    kms = ctx.client("kms")
    key_arn = kms.create_key(
        KeyUsage="KEY_AGREEMENT",
        KeySpec="ECC_NIST_P384",
        Description=ctx.unique_name("sim2real-ecdh-lenient-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    kms_public = serialization.load_der_public_key(kms.get_public_key(KeyId=key_arn)["PublicKey"])
    peer = ec.generate_private_key(ec.SECP384R1())
    peer_der = peer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    expected = peer.exchange(ec.ECDH(), kms_public)

    def derive(**extra):
        return kms.derive_shared_secret(
            KeyId=key_arn, KeyAgreementAlgorithm="ECDH", PublicKey=peer_der, **extra
        )

    tokenless = derive()
    assert tokenless["SharedSecret"] == expected, (
        f"the tokenless secret ({len(tokenless['SharedSecret'])} bytes) differs from the peer's ECDH"
    )

    with_token = derive(GrantTokens=[_UNPARSEABLE_TOKEN])
    assert with_token["KeyId"] == key_arn, f"the derivation named key {with_token['KeyId']!r}"
    assert with_token["SharedSecret"] == expected, (
        "with an unparseable grant token the derived secret differs from the peer's ECDH"
    )
    assert (with_token["KeyAgreementAlgorithm"], with_token["KeyOrigin"]) == ("ECDH", "AWS_KMS"), (
        f"the derivation reported {with_token['KeyAgreementAlgorithm']!r}/{with_token['KeyOrigin']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
