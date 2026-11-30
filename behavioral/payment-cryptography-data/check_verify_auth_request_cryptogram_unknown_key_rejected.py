"""verify-auth-request-cryptogram-unknown-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-auth-request-cryptogram-unknown-key-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

CARD_PAN = "4000123412341234"
ARQC_INPUT = "00000000500000000000000008260000000000082625011500AB12CD34000000"
ABSENT_KEY_ID = "nokeyhere0000000"


def _refusal(call):
    """The ClientError ``call`` raises; a success raises AssertionError naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, but a refusal was expected: {answer!r}")


def _new_issuer_key(ctx, pc):
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
            "KeyModesOfUse": {"DeriveKey": True},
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
    """VerifyAuthRequestCryptogram against a key ARN or alias that does not exist answers 404
    ResourceNotFoundException naming the missing identifier, while the real key verifies the ARQC.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    key_arn = _new_issuer_key(ctx, pc)
    session = {
        "EmvCommon": {
            "PrimaryAccountNumber": CARD_PAN,
            "PanSequenceNumber": "01",
            "ApplicationTransactionCounter": "002A",
        }
    }
    arqc = data.generate_auth_request_cryptogram(
        KeyIdentifier=key_arn,
        TransactionData=ARQC_INPUT,
        MajorKeyDerivationMode="EMV_OPTION_A",
        SessionKeyDerivationAttributes=session,
    )["AuthRequestCryptogram"]

    def verify(identifier):
        return data.verify_auth_request_cryptogram(
            KeyIdentifier=identifier,
            TransactionData=ARQC_INPUT,
            AuthRequestCryptogram=arqc,
            MajorKeyDerivationMode="EMV_OPTION_A",
            SessionKeyDerivationAttributes=session,
        )

    before = verify(key_arn)
    assert before["KeyArn"] == key_arn, f"verify reported KeyArn {before['KeyArn']!r}"

    absent_arn = key_arn.rsplit("/", 1)[0] + "/" + ABSENT_KEY_ID
    err = _refusal(lambda: verify(absent_arn))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("ResourceNotFoundException", ""), f"unknown key ARN answered {got!r}"
    assert err.response["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"unknown key ARN answered HTTP {err.response['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert err.response.get("ResourceId") == absent_arn, (
        f"ResourceId was {err.response.get('ResourceId')!r}, expected the requested key ARN"
    )

    alias = ctx.unique_name("alias/sim2real-arqc-")
    err = _refusal(lambda: verify(alias))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("ResourceNotFoundException", ""), f"unknown alias answered {got!r}"
    assert err.response.get("ResourceId") == f"{ctx.account}/{alias}", (
        f"ResourceId for the unknown alias was {err.response.get('ResourceId')!r}, "
        f"expected the caller's account id, a slash and the alias name"
    )

    after = verify(key_arn)
    assert after["KeyCheckValue"] == before["KeyCheckValue"], (
        f"KeyCheckValue moved from {before['KeyCheckValue']!r} to {after['KeyCheckValue']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
