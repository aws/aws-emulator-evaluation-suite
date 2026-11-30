"""verify-card-validation-data-non-digit-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-card-validation-data-non-digit-value-rejected"
GROUP = "input-validation"
SERVICES = ["payment-cryptography-data"]

PAN = "4895370012003478"
CVV2 = {"CardVerificationValue2": {"CardExpiryDate": "0431"}}
PATTERN_RULE = "failed to satisfy constraint: Member must satisfy regular expression pattern: ^[0-9]+$"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyCardValidationData refuses a ValidationData holding a letter with ValidationException,
    its exact message and a fieldList entry at /ValidationData; the digit value it came from verifies."""
    keys = ctx.client("payment-cryptography")
    crypto = ctx.client("payment-cryptography-data")

    key = keys.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_C0_CARD_VERIFICATION_KEY",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-cvv2")}],
    )["Key"]
    key_arn = key["KeyArn"]
    ctx.on_cleanup(_remove_key(keys, key_arn))

    value = crypto.generate_card_validation_data(
        KeyIdentifier=key_arn, PrimaryAccountNumber=PAN, GenerationAttributes=CVV2
    )["ValidationData"]
    assert len(value) == 3 and value.isdigit(), f"CVV2 should be three digits, got {value!r}"

    def verify(candidate):
        return crypto.verify_card_validation_data(
            KeyIdentifier=key_arn,
            PrimaryAccountNumber=PAN,
            VerificationAttributes=CVV2,
            ValidationData=candidate,
        )

    assert verify(value)["KeyArn"] == key_arn, "the generated CVV2 did not verify under its CVK"

    # Same length, last digit swapped for a hex letter: only the character class is wrong.
    lettered = value[:2] + "F"
    code, message, fields = _validation_failure(lambda: verify(lettered))
    expected_field = f"Value at '/ValidationData' {PATTERN_RULE}"
    assert (code, message) == ("ValidationException", f"1 validation error detected. {expected_field}"), (
        f"non-digit ValidationData: got code {code!r}, message {message!r}"
    )
    assert fields == [{"path": "/ValidationData", "message": expected_field}], (
        f"fieldList should name only /ValidationData; got {fields!r}"
    )

    assert verify(value)["KeyCheckValue"] == key["KeyCheckValue"], (
        "the digit-only value must still verify after the refused request"
    )


def _validation_failure(call):
    """Code, message and fieldList of a request the service must refuse."""
    try:
        call()
    except ClientError as exc:
        body = exc.response
        return body["Error"]["Code"], body["Error"].get("Message"), body.get("fieldList")
    raise AssertionError("the request was accepted; a ValidationException was expected")


def _remove_key(keys, arn):
    def remove() -> None:
        try:
            keys.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
