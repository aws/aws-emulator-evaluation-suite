"""generate-card-validation-data-unknown-alias-not-found-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-card-validation-data-unknown-alias-not-found-rejected"
GROUP = "key-resolution"
SERVICES = ["payment-cryptography-data"]

PAN = "6011000990139424"
CVV1 = {"CardVerificationValue1": {"CardExpiryDate": "1229", "ServiceCode": "201"}}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateCardValidationData through an alias that was never created answers 404
    ResourceNotFound with ResourceId '<account>/<alias>'; a live alias to a CVK computes the CVV."""
    pcc = ctx.client("payment-cryptography")
    pcd = ctx.client("payment-cryptography-data")

    cvk = pcc.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_C0_CARD_VERIFICATION_KEY",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    cvk_arn = cvk["KeyArn"]
    ctx.on_cleanup(_undo(lambda: pcc.delete_key(KeyIdentifier=cvk_arn, DeleteKeyInDays=3)))

    live_alias = "alias/" + ctx.unique_name("sim2real-cvk-live")
    pcc.create_alias(AliasName=live_alias, KeyArn=cvk_arn)
    ctx.on_cleanup(_undo(lambda: pcc.delete_alias(AliasName=live_alias)))

    by_arn = pcd.generate_card_validation_data(
        KeyIdentifier=cvk_arn, PrimaryAccountNumber=PAN, GenerationAttributes=CVV1
    )
    by_alias = _through_new_alias(
        lambda: pcd.generate_card_validation_data(
            KeyIdentifier=live_alias, PrimaryAccountNumber=PAN, GenerationAttributes=CVV1
        )
    )
    assert (by_alias["KeyArn"], by_alias["ValidationData"]) == (cvk_arn, by_arn["ValidationData"]), (
        f"alias resolved to {by_alias['KeyArn']!r} with CVV {by_alias['ValidationData']!r}; "
        f"the CVK itself gave {by_arn['ValidationData']!r}"
    )

    missing_alias = "alias/" + ctx.unique_name("sim2real-cvk-missing")
    lookup = _rejection(lambda: pcc.get_alias(AliasName=missing_alias))
    assert lookup[1] == "ResourceNotFoundException", (
        f"precondition: GetAlias on a never-created alias returned {lookup[1]!r}"
    )

    status, code, message, resp = _rejection(
        lambda: pcd.generate_card_validation_data(
            KeyIdentifier=missing_alias, PrimaryAccountNumber=PAN, GenerationAttributes=CVV1
        )
    )
    assert (status, code, message) == (404, "ResourceNotFoundException", ""), (
        f"missing alias: status {status!r}, code {code!r}, message {message!r}"
    )
    want_id = f"{ctx.account}/{missing_alias}"
    assert resp.get("ResourceId") == want_id, (
        f"ResourceId should be '<account>/{missing_alias}', got a value of length "
        f"{len(str(resp.get('ResourceId')))} ending {str(resp.get('ResourceId'))[-40:]!r}"
    )
    assert "ValidationData" not in resp, "a refused generation still returned validation data"


def _through_new_alias(call):
    """Call through an alias just created, waiting out its propagation to the data plane."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt * 0.5, 2.0))
    raise AssertionError("unreachable")


def _rejection(call):
    """Status, code, message and response of a call that must be refused."""
    try:
        call()
    except ClientError as exc:
        r = exc.response
        return r["ResponseMetadata"]["HTTPStatusCode"], r["Error"]["Code"], r["Error"].get("Message"), r
    raise AssertionError("the call was accepted; a refusal was expected")


def _undo(delete):
    def run_delete() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_delete


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
