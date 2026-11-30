"""verify-pin-data-ibm3624-wrong-offset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-pin-data-ibm3624-wrong-offset-rejected"
GROUP = "verification-semantics"
SERVICES = ["payment-cryptography-data"]

PAN = "5204730000001003"
IBM_COMMON = {
    "DecimalizationTable": "0123456789012345",
    "PinValidationDataPadCharacter": "F",
    "PinValidationData": "5204730000",
}


@tags("axis:rejection", "cap:unclassified", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyPinData with IBM 3624 attributes accepts the PIN offset GeneratePinData returned for the
    PIN block and refuses that offset with one digit changed: VerificationFailed, Reason INVALID_PIN."""
    kc = ctx.client("payment-cryptography")
    dc = ctx.client("payment-cryptography-data")

    pvk = _new_key(ctx, kc, "TR31_V1_IBM3624_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    pek = _new_key(
        ctx, kc, "TR31_P0_PIN_ENCRYPTION_KEY",
        {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
    )

    issued = dc.generate_pin_data(
        GenerationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=pek,
        PrimaryAccountNumber=PAN,
        PinBlockFormat="ISO_FORMAT_0",
        GenerationAttributes={"Ibm3624RandomPin": dict(IBM_COMMON)},
    )
    offset = issued["PinData"]["PinOffset"]
    block = issued["EncryptedPinBlock"]
    assert len(offset) == 4 and offset.isdigit(), f"a 4-digit PIN offset was expected, got {offset!r}"

    def verify(candidate_offset):
        return dc.verify_pin_data(
            VerificationKeyIdentifier=pvk,
            EncryptionKeyIdentifier=pek,
            VerificationAttributes={"Ibm3624Pin": {**IBM_COMMON, "PinOffset": candidate_offset}},
            EncryptedPinBlock=block,
            PrimaryAccountNumber=PAN,
            PinBlockFormat="ISO_FORMAT_0",
        )

    ok = verify(offset)
    assert (ok["VerificationKeyArn"], ok["EncryptionKeyArn"]) == (pvk, pek), (
        f"verify echoed keys {ok['VerificationKeyArn']!r}, {ok['EncryptionKeyArn']!r}"
    )

    # Each offset digit adds to one natural-PIN digit mod 10, so changing one always changes the PIN.
    shifted = offset[:-1] + str((int(offset[-1]) + 5) % 10)
    try:
        verify(shifted)
    except ClientError as exc:
        err = exc.response
    else:
        raise AssertionError("an IBM 3624 offset with its last digit changed verified")
    got = (err["Error"]["Code"], err["Error"].get("Message"), err.get("Reason"))
    assert got == ("VerificationFailedException", "Pin block verification failed.", "INVALID_PIN"), (
        f"changed offset: got (code, message, Reason) {got!r}"
    )
    assert err["ResponseMetadata"]["HTTPStatusCode"] == 400, (
        f"VerificationFailedException should be HTTP 400, got {err['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    assert verify(offset)["VerificationKeyCheckValue"] == issued["GenerationKeyCheckValue"], (
        "the issued offset must still verify after the refused attempt"
    )


def _new_key(ctx, kc, usage, modes):
    arn = kc.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-ibm3624")}],
    )["Key"]["KeyArn"]

    def delete() -> None:
        try:
            kc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(delete)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
