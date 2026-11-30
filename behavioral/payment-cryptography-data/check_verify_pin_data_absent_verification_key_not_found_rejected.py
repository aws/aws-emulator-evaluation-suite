"""verify-pin-data-absent-verification-key-not-found-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-pin-data-absent-verification-key-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

PAN = "4111111111111111"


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """VerifyPinData accepts a Visa PVV under the key that generated it, and refuses a verification
    key ARN never created with ResourceNotFoundException whose ResourceId is that ARN.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_VerifyPinData.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    def fresh(usage: str, modes: dict) -> str:
        arn = _key_arn_shaped(ctx, pc.create_key(
            Exportable=False,
            KeyAttributes={"KeyUsage": usage, "KeyClass": "SYMMETRIC_KEY",
                           "KeyAlgorithm": "TDES_2KEY", "KeyModesOfUse": modes},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Key"]["KeyArn"])
        ctx.on_cleanup(_teardown(
            lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3),
            "ResourceNotFoundException",
        ))
        return arn

    verifier = fresh("TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    pek = fresh("TR31_P0_PIN_ENCRYPTION_KEY",
                {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True})

    made = data.generate_pin_data(
        GenerationKeyIdentifier=verifier, EncryptionKeyIdentifier=pek, PrimaryAccountNumber=PAN,
        PinBlockFormat="ISO_FORMAT_0", GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": 3}},
    )
    request = {
        "EncryptionKeyIdentifier": pek,
        "VerificationAttributes": {"VisaPin": {
            "PinVerificationKeyIndex": 3, "VerificationValue": made["PinData"]["VerificationValue"],
        }},
        "EncryptedPinBlock": made["EncryptedPinBlock"],
        "PrimaryAccountNumber": PAN,
        "PinBlockFormat": "ISO_FORMAT_0",
    }

    accepted = data.verify_pin_data(VerificationKeyIdentifier=verifier, **request)
    assert accepted["VerificationKeyArn"] == verifier, (
        "VerifyPinData reported a verification key other than the one that generated the PVV"
    )

    nowhere = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:key/{ctx.unique_name('gone')}"
    err = _refusal(lambda: data.verify_pin_data(VerificationKeyIdentifier=nowhere, **request))
    got = (err["Error"]["Code"], err["Error"].get("Message", ""))
    assert got == ("ResourceNotFoundException", ""), (
        f"VerifyPinData with a verification key never created answered {got!r}, "
        f"expected ('ResourceNotFoundException', '')"
    )
    status = err["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 404, f"the refusal carried status {status!r}, expected 404"
    assert err.get("ResourceId") == nowhere, (
        "ResourceId did not name the verification key ARN the request sent "
        f"(got {len(str(err.get('ResourceId')))} chars)"
    )

    again = data.verify_pin_data(VerificationKeyIdentifier=verifier, **request)
    assert again["EncryptionKeyArn"] == pek, (
        "after the refusal the same PIN block no longer verified under its own keys"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
