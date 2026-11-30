"""translate-pin-data-block-under-other-pek-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translate-pin-data-block-under-other-pek-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

ACCOUNT_PAN = "6011000990139424"
BAD_BLOCK = ("ValidationException", "Pin block provided is invalid.")
PEK_MODES = {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True}


def _refusal(call):
    """The ClientError ``call`` raises; a success raises AssertionError naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, but a refusal was expected: {answer!r}")


def _key(ctx, pc, usage, modes):
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"]

    def drop(key_arn=arn):
        try:
            pc.delete_key(KeyIdentifier=key_arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TranslatePinData decrypts the incoming block under the named incoming PEK: naming a PEK that
    did not encrypt it is refused as an invalid PIN block, while the right PEK yields a verifiable block.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    pvk = _key(ctx, pc, "TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    acquirer_pek = _key(ctx, pc, "TR31_P0_PIN_ENCRYPTION_KEY", PEK_MODES)
    issuer_pek = _key(ctx, pc, "TR31_P0_PIN_ENCRYPTION_KEY", PEK_MODES)

    issued = data.generate_pin_data(
        GenerationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=acquirer_pek,
        GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": 1}},
        PinBlockFormat="ISO_FORMAT_0",
        PrimaryAccountNumber=ACCOUNT_PAN,
    )
    block = issued["EncryptedPinBlock"]
    pvv = issued["PinData"]["VerificationValue"]
    iso0 = {"IsoFormat0": {"PrimaryAccountNumber": ACCOUNT_PAN}}
    iso3 = {"IsoFormat3": {"PrimaryAccountNumber": ACCOUNT_PAN}}

    err = _refusal(lambda: data.translate_pin_data(
        IncomingKeyIdentifier=issuer_pek,
        OutgoingKeyIdentifier=acquirer_pek,
        IncomingTranslationAttributes=iso0,
        OutgoingTranslationAttributes=iso3,
        EncryptedPinBlock=block,
    ))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == BAD_BLOCK, f"a block under another PEK answered {got!r}"

    moved = data.translate_pin_data(
        IncomingKeyIdentifier=acquirer_pek,
        OutgoingKeyIdentifier=issuer_pek,
        IncomingTranslationAttributes=iso0,
        OutgoingTranslationAttributes=iso3,
        EncryptedPinBlock=block,
    )
    assert moved["KeyArn"] == issuer_pek, f"TranslatePinData reported KeyArn {moved['KeyArn']!r}"
    assert moved["PinBlock"].upper() != block.upper(), "the translated block equals the incoming one"

    checked = data.verify_pin_data(
        VerificationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=issuer_pek,
        VerificationAttributes={"VisaPin": {"PinVerificationKeyIndex": 1, "VerificationValue": pvv}},
        EncryptedPinBlock=moved["PinBlock"],
        PrimaryAccountNumber=ACCOUNT_PAN,
        PinBlockFormat="ISO_FORMAT_3",
    )
    assert checked["EncryptionKeyArn"] == issuer_pek, (
        f"VerifyPinData reported EncryptionKeyArn {checked['EncryptionKeyArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
