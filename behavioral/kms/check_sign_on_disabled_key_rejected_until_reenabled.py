"""sign-on-disabled-key-rejected-until-reenabled."""
from __future__ import annotations

import importlib.util
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "sign-on-disabled-key-rejected-until-reenabled"
GROUP = "key-state"
SERVICES = ["kms"]

_PAYLOAD = b"ledger entry 0042: transfer approved"


def _refusal(call, attempts: int = 10):
    """(code, message) of the first refusal ``call`` answers; raises if every attempt succeeds.

    Key state is eventually consistent, so a call made right after a state change may still pass.
    """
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


def _verifies_locally(public_der: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pub = serialization.load_der_public_key(public_der)
    try:
        pub.verify(signature, _PAYLOAD, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Sign with a disabled asymmetric key is refused as disabled while its public key stays readable,
    and once re-enabled the key signs again with the same key pair.
    """
    missing = [m for m in ("cryptography",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    kms = ctx.client("kms")
    meta = kms.create_key(
        KeyUsage="SIGN_VERIFY",
        KeySpec="ECC_NIST_P256",
        Description=ctx.unique_name("sim2real-sign-state-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    public_der = kms.get_public_key(KeyId=key_arn)["PublicKey"]

    def sign():
        return kms.sign(
            KeyId=key_arn, Message=_PAYLOAD, MessageType="RAW", SigningAlgorithm="ECDSA_SHA_256"
        )

    before = sign()
    assert before["KeyId"] == key_arn, f"Sign named key {before['KeyId']!r}, expected the signing key"
    assert _verifies_locally(public_der, before["Signature"]), (
        "the signature made while enabled does not verify against the key's public key"
    )

    kms.disable_key(KeyId=key_arn)
    got = _refusal(sign)
    assert got == ("DisabledException", f"{key_arn} is disabled."), (
        f"Sign on the disabled key answered {got!r}"
    )

    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert (state["KeyState"], state["Enabled"]) == ("Disabled", False), (
        f"after the refused Sign the key reads {state['KeyState']!r}/{state['Enabled']!r}"
    )
    still_public = kms.get_public_key(KeyId=key_arn)["PublicKey"]
    assert still_public == public_der, "GetPublicKey on the disabled key returned a different key"

    kms.enable_key(KeyId=key_arn)
    after = _accepted(sign)
    assert after["SigningAlgorithm"] == "ECDSA_SHA_256", (
        f"re-enabled Sign reported algorithm {after['SigningAlgorithm']!r}"
    )
    assert _verifies_locally(public_der, after["Signature"]), (
        "the signature made after re-enabling does not verify against the original public key"
    )
    verdict = kms.verify(
        KeyId=key_arn,
        Message=_PAYLOAD,
        MessageType="RAW",
        Signature=before["Signature"],
        SigningAlgorithm="ECDSA_SHA_256",
    )
    assert verdict["SignatureValid"] is True, (
        f"the signature made before disabling no longer verifies: {verdict['SignatureValid']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
