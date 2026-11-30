"""generate-card-validation-data-length-above-five-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-card-validation-data-length-above-five-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

CARD_PAN = "349876543210987"
CSC2_ATTRS = {"AmexCardSecurityCodeVersion2": {"CardExpiryDate": "0930", "ServiceCode": "201"}}


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, list]:
    """(code, message, fieldList) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("fieldList", [])
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateCardValidationData accepts ValidationDataLength 5 for an AMEX CSC2, returning a
    5-digit value that verifies, and refuses 6 with ValidationException naming the member and its range.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_GenerateCardValidationData.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    cvk = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_C0_CARD_VERIFICATION_KEY",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    cvk_arn = cvk["KeyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=cvk_arn: pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3),
            "ResourceNotFoundException",
        )
    )

    def generate(length):
        return data.generate_card_validation_data(
            KeyIdentifier=cvk_arn,
            PrimaryAccountNumber=CARD_PAN,
            GenerationAttributes=CSC2_ATTRS,
            ValidationDataLength=length,
        )

    # The legal neighbour: the documented maximum is served and its value verifies.
    at_max = generate(5)
    value = at_max["ValidationData"]
    assert len(value) == 5 and value.isdigit(), f"ValidationDataLength 5 produced {len(value)} chars"
    assert at_max["KeyArn"] == cvk_arn, "GenerateCardValidationData answered for a different key"
    checked = data.verify_card_validation_data(
        KeyIdentifier=cvk_arn,
        PrimaryAccountNumber=CARD_PAN,
        VerificationAttributes=CSC2_ATTRS,
        ValidationData=value,
    )
    assert checked["KeyCheckValue"] == cvk["KeyCheckValue"], (
        f"verification ran under KeyCheckValue {checked['KeyCheckValue']!r}, not {cvk['KeyCheckValue']!r}"
    )

    code, message, fields = _refusal(lambda: generate(6))
    detail = (
        "Value at '/ValidationDataLength' failed to satisfy constraint: "
        "Member must be between 3 and 5, inclusive"
    )
    assert (code, message) == ("ValidationException", f"1 validation error detected. {detail}"), (
        f"ValidationDataLength 6 gave {(code, message)!r}"
    )
    assert fields == [{"path": "/ValidationDataLength", "message": detail}], (
        f"the refusal's fieldList was {fields!r}"
    )

    state = pc.get_key(KeyIdentifier=cvk_arn)["Key"]["KeyState"]
    assert state == "CREATE_COMPLETE", f"the refused request moved the key to state {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
