"""data-key-pair-without-plaintext-on-disabled-key-rejected."""
from __future__ import annotations

import importlib.util
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "data-key-pair-without-plaintext-on-disabled-key-rejected"
GROUP = "key-state"
SERVICES = ["kms"]

_CONTEXT = {"tenant": "blue", "purpose": "device-identity"}


def _refusal(call, attempts: int = 10):
    """(code, message) of the first refusal ``call`` answers; raises if every attempt succeeds."""
    answered = None
    for _ in range(attempts):
        try:
            answered = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(1)
    raise AssertionError(f"expected a refusal, but the call kept succeeding: {answered!r}")


def _accepted(call, attempts: int = 10):
    """The first successful answer of ``call``, waiting out only DisabledException."""
    for _ in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DisabledException":
                raise
        time.sleep(1)
    raise AssertionError(f"the call was still refused as disabled after {attempts} attempts")


def _public_of(kms, pair: dict) -> bytes:
    """SubjectPublicKeyInfo DER recomputed from the pair's private key, unwrapped through Decrypt."""
    from cryptography.hazmat.primitives import serialization
    private_der = kms.decrypt(
        CiphertextBlob=pair["PrivateKeyCiphertextBlob"], EncryptionContext=_CONTEXT
    )["Plaintext"]
    private = serialization.load_der_private_key(private_der, password=None)
    return private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateDataKeyPairWithoutPlaintext under a disabled key is refused as disabled, and after
    re-enabling, the identical call returns a pair whose wrapped private key matches its public key.
    """
    missing = [m for m in ("cryptography",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    kms = ctx.client("kms")
    meta = kms.create_key(
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Description=ctx.unique_name("sim2real-pair-state-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    def make_pair():
        return kms.generate_data_key_pair_without_plaintext(
            KeyId=key_arn, KeyPairSpec="ECC_NIST_P256", EncryptionContext=_CONTEXT
        )

    first = make_pair()
    assert "PrivateKeyPlaintext" not in first, "the without-plaintext call returned a plaintext key"
    assert (first["KeyId"], first["KeyPairSpec"]) == (key_arn, "ECC_NIST_P256"), (
        f"pair reported key/spec {first['KeyId']!r}/{first['KeyPairSpec']!r}"
    )
    assert _public_of(kms, first) == first["PublicKey"], (
        "the unwrapped private key does not match the public key returned beside it"
    )

    kms.disable_key(KeyId=key_arn)
    got = _refusal(make_pair)
    assert got == ("DisabledException", f"{key_arn} is disabled."), (
        f"GenerateDataKeyPairWithoutPlaintext on the disabled key answered {got!r}"
    )
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert (state["KeyState"], state["Enabled"]) == ("Disabled", False), (
        f"after the refused call the key reads {state['KeyState']!r}/{state['Enabled']!r}"
    )

    kms.enable_key(KeyId=key_arn)
    second = _accepted(make_pair)
    assert second["PublicKey"] != first["PublicKey"], "a fresh call returned the earlier key pair"
    assert _public_of(kms, second) == second["PublicKey"], (
        "after re-enabling, the unwrapped private key does not match its public key"
    )
    assert _public_of(kms, first) == first["PublicKey"], (
        "the pair wrapped before disabling no longer unwraps to its own public key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
