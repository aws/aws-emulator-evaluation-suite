"""verify-pin-data-visa-pvv-with-ibm3624-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-pin-data-visa-pvv-with-ibm3624-key-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

PAN = "4111111111111111"
PVKI = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key(ctx, usage: str, modes: dict) -> str:
    """The ARN of a new TDES_2KEY key with ``usage`` and ``modes``, deleted at cleanup."""
    pc = ctx.client("payment-cryptography")
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-pvv-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda: pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    return arn


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyPinData checks a Visa PVV only under a TR31_V2 Visa verification key: the genuine
    PVV verifies under it, and the same request under a TR31_V1 IBM3624 key is refused.
    """
    data = ctx.client("payment-cryptography-data")
    visa_pvk = _key(ctx, "TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    ibm_pvk = _key(ctx, "TR31_V1_IBM3624_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    pek = _key(ctx, "TR31_P0_PIN_ENCRYPTION_KEY",
               {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True})

    issued = data.generate_pin_data(
        GenerationKeyIdentifier=visa_pvk,
        EncryptionKeyIdentifier=pek,
        PrimaryAccountNumber=PAN,
        PinBlockFormat="ISO_FORMAT_0",
        GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": PVKI}},
    )
    pvv = issued["PinData"]["VerificationValue"]
    assert len(pvv) == 4 and pvv.isdigit(), f"expected a 4-digit Visa PVV, got {pvv!r}"

    def verify(verification_key: str) -> dict:
        return data.verify_pin_data(
            VerificationKeyIdentifier=verification_key,
            EncryptionKeyIdentifier=pek,
            VerificationAttributes={
                "VisaPin": {"PinVerificationKeyIndex": PVKI, "VerificationValue": pvv}
            },
            EncryptedPinBlock=issued["EncryptedPinBlock"],
            PrimaryAccountNumber=PAN,
            PinBlockFormat="ISO_FORMAT_0",
        )

    ok = verify(visa_pvk)
    assert (ok["VerificationKeyArn"], ok["EncryptionKeyArn"]) == (visa_pvk, pek), (
        "a successful verification reported key ARNs other than the two it was given"
    )

    err = _refusal(lambda: verify(ibm_pvk))
    got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
    expected = (
        "ValidationException", f"KeyUsage of the input key {ibm_pvk} is invalid for the operation.",
    )
    assert got == expected, f"a Visa PVV under an IBM3624 key gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
