"""generate-auth-request-cryptogram-unknown-key-not-found-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-auth-request-cryptogram-unknown-key-not-found-rejected"
GROUP = "key-resolution"
SERVICES = ["payment-cryptography-data"]

EMV_SESSION = {
    "EmvCommon": {
        "PrimaryAccountNumber": "5413330089020011",
        "PanSequenceNumber": "01",
        "ApplicationTransactionCounter": "002A",
    }
}
TXN_DATA = "0000000015000000000000000008400000000000084026112100123456780000"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateAuthRequestCryptogram under an unknown key ARN answers 404 ResourceNotFound naming
    that ARN; the identical request under the issuer key yields an ARQC that verifies."""
    control = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    imk = control.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
            "KeyModesOfUse": {"DeriveKey": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-imkac")}],
    )["Key"]
    imk_arn = imk["KeyArn"]
    ctx.on_cleanup(_key_remover(control, imk_arn))

    def generate(key_identifier):
        return data.generate_auth_request_cryptogram(
            KeyIdentifier=key_identifier,
            TransactionData=TXN_DATA,
            MajorKeyDerivationMode="EMV_OPTION_A",
            SessionKeyDerivationAttributes=EMV_SESSION,
        )

    arqc = generate(imk_arn)["AuthRequestCryptogram"]
    verified = data.verify_auth_request_cryptogram(
        KeyIdentifier=imk_arn,
        TransactionData=TXN_DATA,
        AuthRequestCryptogram=arqc,
        MajorKeyDerivationMode="EMV_OPTION_A",
        SessionKeyDerivationAttributes=EMV_SESSION,
        AuthResponseAttributes={"ArpcMethod1": {"AuthResponseCode": "3030"}},
    )
    assert verified["KeyCheckValue"] == imk["KeyCheckValue"], (
        f"verify reported KCV {verified['KeyCheckValue']!r}, key has {imk['KeyCheckValue']!r}"
    )

    prefix, own_id = imk_arn.rsplit("/", 1)
    unknown_arn = f"{prefix}/{own_id[1:]}{own_id[0]}"
    assert unknown_arn != imk_arn, f"rotated key id equals the original: {own_id!r}"
    gone = _refused(lambda: control.get_key(KeyIdentifier=unknown_arn))
    assert gone[1] == "ResourceNotFoundException", (
        f"precondition: GetKey on the unknown ARN should be not-found, got {gone[1]!r}"
    )

    status, code, message, response = _refused(lambda: generate(unknown_arn))
    assert (status, code, message) == (404, "ResourceNotFoundException", ""), (
        f"unknown IMK ARN: got ({status!r}, {code!r}, {message!r})"
    )
    assert response.get("ResourceId") == unknown_arn, (
        f"ResourceId {response.get('ResourceId')!r} does not name the requested ARN"
    )
    assert "AuthRequestCryptogram" not in response, "a refused request still carried a cryptogram"

    assert generate(imk_arn)["AuthRequestCryptogram"] == arqc, (
        "the same inputs under the same key must derive the same ARQC after the refusal"
    )


def _refused(call):
    """The status, error code, message and raw response of a call expected to fail."""
    try:
        call()
    except ClientError as exc:
        meta = exc.response["ResponseMetadata"]
        err = exc.response["Error"]
        return meta["HTTPStatusCode"], err["Code"], err.get("Message"), exc.response
    raise AssertionError("expected a refusal, the call succeeded")


def _key_remover(control, arn):
    def remove() -> None:
        try:
            control.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
