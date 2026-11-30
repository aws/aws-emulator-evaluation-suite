"""generate-pin-data-iso-format-0-without-pan-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-pin-data-iso-format-0-without-pan-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

CARDHOLDER_PAN = "4111222233334444"
NO_PAN = (
    "ValidationException",
    "Primary Account Number is required for PIN block format ISO_FORMAT_0. "
    "Please provide a valid PAN value.",
)


def _refusal(call):
    """The ClientError ``call`` raises; a success raises AssertionError naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, but a refusal was expected: {answer!r}")


def _make_key(ctx, pc, usage, modes):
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
    """GeneratePinData for an ISO format 0 PIN block, which mixes the PAN into the block, refuses a
    request without PrimaryAccountNumber; with the PAN the block it returns verifies.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    pvk = _make_key(ctx, pc, "TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    pek = _make_key(
        ctx, pc, "TR31_P0_PIN_ENCRYPTION_KEY",
        {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
    )
    visa = {"VisaPin": {"PinVerificationKeyIndex": 2}}

    err = _refusal(lambda: data.generate_pin_data(
        GenerationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=pek,
        GenerationAttributes=visa,
        PinBlockFormat="ISO_FORMAT_0",
    ))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == NO_PAN, f"ISO_FORMAT_0 without a PAN answered {got!r}"
    assert err.response["ResponseMetadata"]["HTTPStatusCode"] == 400, (
        f"ISO_FORMAT_0 without a PAN answered HTTP {err.response['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    made = data.generate_pin_data(
        GenerationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=pek,
        GenerationAttributes=visa,
        PinBlockFormat="ISO_FORMAT_0",
        PrimaryAccountNumber=CARDHOLDER_PAN,
    )
    pvv = made["PinData"]["VerificationValue"]
    assert len(pvv) == 4 and pvv.isdigit(), f"Visa PVV {pvv!r} is not four digits"

    checked = data.verify_pin_data(
        VerificationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=pek,
        VerificationAttributes={"VisaPin": {"PinVerificationKeyIndex": 2, "VerificationValue": pvv}},
        EncryptedPinBlock=made["EncryptedPinBlock"],
        PrimaryAccountNumber=CARDHOLDER_PAN,
        PinBlockFormat="ISO_FORMAT_0",
    )
    assert checked["VerificationKeyArn"] == pvk, (
        f"VerifyPinData reported VerificationKeyArn {checked['VerificationKeyArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
