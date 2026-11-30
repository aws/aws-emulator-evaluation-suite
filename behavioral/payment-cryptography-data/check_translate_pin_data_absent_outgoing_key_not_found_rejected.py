"""translate-pin-data-absent-outgoing-key-not-found-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translate-pin-data-absent-outgoing-key-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

CARD = "4111111111111111"
PEK_MODES = {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True}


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


def _refusal(fn) -> dict:
    """The error response ``fn`` raises; a success raises AssertionError naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_key(ctx, pc, usage: str, modes: dict) -> str:
    """A fresh TDES double-length key, scheduled for deletion at cleanup."""
    arn = _key_arn_shaped(ctx, pc.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyUsage": usage, "KeyClass": "SYMMETRIC_KEY", "KeyAlgorithm": "TDES_2KEY",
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
    """TranslatePinData re-encrypts a PIN block to an existing PEK, whose block then verifies, and
    refuses an outgoing key ARN never created with ResourceNotFoundException naming that ARN.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_TranslatePinData.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    pvk = _make_key(ctx, pc, "TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    acquirer = _make_key(ctx, pc, "TR31_P0_PIN_ENCRYPTION_KEY", PEK_MODES)
    issuer = _make_key(ctx, pc, "TR31_P0_PIN_ENCRYPTION_KEY", PEK_MODES)
    iso0 = {"IsoFormat0": {"PrimaryAccountNumber": CARD}}

    issued = data.generate_pin_data(
        GenerationKeyIdentifier=pvk, EncryptionKeyIdentifier=acquirer, PrimaryAccountNumber=CARD,
        PinBlockFormat="ISO_FORMAT_0",
        GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": 2}},
    )
    block = issued["EncryptedPinBlock"]
    pvv = issued["PinData"]["VerificationValue"]

    moved = data.translate_pin_data(
        IncomingKeyIdentifier=acquirer, OutgoingKeyIdentifier=issuer,
        IncomingTranslationAttributes=iso0, OutgoingTranslationAttributes=iso0,
        EncryptedPinBlock=block,
    )
    assert moved["KeyArn"] == issuer, "TranslatePinData reported a key other than the outgoing PEK"
    checked = data.verify_pin_data(
        VerificationKeyIdentifier=pvk, EncryptionKeyIdentifier=issuer,
        VerificationAttributes={"VisaPin": {"PinVerificationKeyIndex": 2, "VerificationValue": pvv}},
        EncryptedPinBlock=moved["PinBlock"], PrimaryAccountNumber=CARD, PinBlockFormat="ISO_FORMAT_0",
    )
    assert checked["EncryptionKeyArn"] == issuer, "VerifyPinData reported another encryption key"

    suffix = "".join(c for c in ctx.unique_name("absent") if c.isalnum())
    missing = _key_arn_shaped(
        ctx, f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:key/{suffix}"
    )
    err = _refusal(lambda: data.translate_pin_data(
        IncomingKeyIdentifier=acquirer, OutgoingKeyIdentifier=missing,
        IncomingTranslationAttributes=iso0, OutgoingTranslationAttributes=iso0,
        EncryptedPinBlock=block,
    ))
    got = (err["Error"]["Code"], err["Error"].get("Message", ""))
    assert got == ("ResourceNotFoundException", ""), (
        f"TranslatePinData to a key never created answered {got!r}, "
        f"expected ('ResourceNotFoundException', '')"
    )
    assert err["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"the refusal carried status {err['ResponseMetadata']['HTTPStatusCode']!r}, expected 404"
    )
    assert err.get("ResourceId") == missing, (
        "ResourceId did not name the outgoing key ARN the request sent "
        f"(got {len(str(err.get('ResourceId')))} chars)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
