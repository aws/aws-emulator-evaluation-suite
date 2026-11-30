"""verify-mac-generate-only-key-mode-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-mac-generate-only-key-mode-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

PAYLOAD = "736574746c656d656e742d6261746368"
ALGO = {"Algorithm": "HMAC"}
MODES_DOC = "https://docs.aws.amazon.com/payment-cryptography/latest/userguide/crypto-ops-validkeys-ops.html"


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


def _key_arn_shaped(ctx, arn: str) -> str:
    """``arn`` after asserting it is a key ARN of this account and Region."""
    pattern = (
        rf"arn:aws:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}"
    )
    assert re.fullmatch(pattern, arn), (
        f"a key ARN of {len(arn)} chars is not a key ARN of this account and Region"
    )
    return arn


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _hmac_key(ctx, pc, modes: dict) -> str:
    """A fresh HMAC-SHA256 key with ``modes``, scheduled for deletion at cleanup."""
    arn = _key_arn_shaped(ctx, pc.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyUsage": "TR31_M7_HMAC_KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyAlgorithm": "HMAC_SHA256",
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"])
    ctx.on_cleanup(_teardown(
        lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3), "ResourceNotFoundException"
    ))
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A MAC key whose modes of use allow only Generate makes a MAC, but VerifyMac refuses that key
    with ValidationException naming it, while a Generate+Verify key verifies its own MAC.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/crypto-ops-validkeys-ops.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    signer = _hmac_key(ctx, pc, {"Generate": True})
    paired = _hmac_key(ctx, pc, {"Generate": True, "Verify": True})

    signer_mac = data.generate_mac(
        KeyIdentifier=signer, MessageData=PAYLOAD, GenerationAttributes=ALGO
    )["Mac"]
    paired_mac = data.generate_mac(
        KeyIdentifier=paired, MessageData=PAYLOAD, GenerationAttributes=ALGO
    )["Mac"]

    ok = data.verify_mac(
        KeyIdentifier=paired, MessageData=PAYLOAD, Mac=paired_mac, VerificationAttributes=ALGO
    )
    assert ok["KeyArn"] == paired, "VerifyMac under the Generate+Verify key reported another key"

    got = _refused(lambda: data.verify_mac(
        KeyIdentifier=signer, MessageData=PAYLOAD, Mac=signer_mac, VerificationAttributes=ALGO
    ))
    want = (
        "ValidationException",
        f"KeyModesOfUse of the input key {signer} is invalid for the operation. Refer to "
        f"{MODES_DOC} for valid key modes of use for this operation.",
    )
    assert got == want, (
        f"VerifyMac under a Generate-only key answered "
        f"{(got[0], got[1].replace(signer, '<signer ARN>'))!r}, expected "
        f"{(want[0], want[1].replace(signer, '<signer ARN>'))!r}"
    )

    # The signer's MAC is bound to the signer's key: the other key reads it as a mismatch.
    cross = _refused(lambda: data.verify_mac(
        KeyIdentifier=paired, MessageData=PAYLOAD, Mac=signer_mac, VerificationAttributes=ALGO
    ))
    assert cross == ("VerificationFailedException", "Mac verification failed."), (
        f"verifying the Generate-only key's MAC under a different key answered {cross!r}"
    )

    modes = pc.get_key(KeyIdentifier=signer)["Key"]["KeyAttributes"]["KeyModesOfUse"]
    assert modes.get("Generate") is True and modes.get("Verify") is False, (
        f"the Generate-only key now reads modes {modes!r}; the refusal must leave them unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
