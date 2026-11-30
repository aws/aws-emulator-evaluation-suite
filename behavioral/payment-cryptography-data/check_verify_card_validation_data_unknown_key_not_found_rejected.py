"""verify-card-validation-data-unknown-key-not-found-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-card-validation-data-unknown-key-not-found-rejected"
GROUP = "key-resolution"
SERVICES = ["payment-cryptography-data"]

CARD_NUMBER = "4000123412341234"
CVV2_INPUT = {"CardVerificationValue2": {"CardExpiryDate": "0830"}}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyCardValidationData naming a key ARN that does not exist answers 404 ResourceNotFound
    with the ARN as ResourceId, while the same CVV2 verifies under the CVK that computed it."""
    control = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    created = control.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_C0_CARD_VERIFICATION_KEY",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-cvk")}],
    )["Key"]
    cvk_arn = created["KeyArn"]
    ctx.on_cleanup(_drop_key(control, cvk_arn))

    cvv2 = data.generate_card_validation_data(
        KeyIdentifier=cvk_arn, PrimaryAccountNumber=CARD_NUMBER, GenerationAttributes=CVV2_INPUT
    )["ValidationData"]

    accepted = data.verify_card_validation_data(
        KeyIdentifier=cvk_arn,
        PrimaryAccountNumber=CARD_NUMBER,
        VerificationAttributes=CVV2_INPUT,
        ValidationData=cvv2,
    )
    assert accepted["KeyArn"] == cvk_arn, f"control verify echoed KeyArn {accepted['KeyArn']!r}"

    # Same account and Region, a key id the account never minted: the CVK's own id reversed.
    own_id = cvk_arn.rsplit("/", 1)[1]
    absent_arn = cvk_arn.rsplit("/", 1)[0] + "/" + own_id[::-1]
    assert absent_arn != cvk_arn, f"reversed key id equals the original: {own_id!r}"
    lookup_code = _failure(lambda: control.get_key(KeyIdentifier=absent_arn))[1]
    assert lookup_code == "ResourceNotFoundException", (
        f"precondition: GetKey on the absent key ARN returned {lookup_code!r}"
    )

    status, code, message, body = _failure(
        lambda: data.verify_card_validation_data(
            KeyIdentifier=absent_arn,
            PrimaryAccountNumber=CARD_NUMBER,
            VerificationAttributes=CVV2_INPUT,
            ValidationData=cvv2,
        )
    )
    assert (status, code, message) == (404, "ResourceNotFoundException", ""), (
        f"unknown key ARN: got status {status!r}, code {code!r}, message {message!r}"
    )
    assert body.get("ResourceId") == absent_arn, (
        f"ResourceId should name the requested key ARN; got {body.get('ResourceId')!r}"
    )

    again = data.verify_card_validation_data(
        KeyIdentifier=cvk_arn,
        PrimaryAccountNumber=CARD_NUMBER,
        VerificationAttributes=CVV2_INPUT,
        ValidationData=cvv2,
    )
    assert again["KeyCheckValue"] == created["KeyCheckValue"], (
        f"KCV after the refusal {again['KeyCheckValue']!r} != at create {created['KeyCheckValue']!r}"
    )


def _failure(call):
    """Run ``call``, which must fail, and return its HTTP status, code, message and body."""
    try:
        call()
    except ClientError as exc:
        resp = exc.response
        return (
            resp["ResponseMetadata"]["HTTPStatusCode"],
            resp["Error"]["Code"],
            resp["Error"].get("Message"),
            resp,
        )
    raise AssertionError("call succeeded where a refusal was expected")


def _drop_key(control, arn):
    def drop() -> None:
        try:
            control.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
