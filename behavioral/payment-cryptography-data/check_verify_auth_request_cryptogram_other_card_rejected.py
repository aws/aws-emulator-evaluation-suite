"""verify-auth-request-cryptogram-other-card-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-auth-request-cryptogram-other-card-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

ISSUED_PAN = "5100990011223344"
OTHER_PAN = "5100990011223351"
TERMINAL_DATA = "000000012500000000000000097800800080000978251003000F1E2D3C1A03000000000000000000"
FAILED = ("VerificationFailedException", "Auth request cryptogram verification failed.")


def _refusal(call):
    """The ClientError ``call`` raises; a success raises AssertionError naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, but a refusal was expected: {answer!r}")


def _derivation(pan, atc):
    return {
        "EmvCommon": {
            "PrimaryAccountNumber": pan,
            "PanSequenceNumber": "00",
            "ApplicationTransactionCounter": atc,
        }
    }


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ARQC binds the card's PAN and transaction counter through the session key: verifying it
    with another PAN or counter fails with VerificationFailedException, the issued pair verifies.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    key_arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
            "KeyModesOfUse": {"DeriveKey": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"]

    def drop(arn=key_arn):
        try:
            pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)

    arqc = data.generate_auth_request_cryptogram(
        KeyIdentifier=key_arn,
        TransactionData=TERMINAL_DATA,
        MajorKeyDerivationMode="EMV_OPTION_A",
        SessionKeyDerivationAttributes=_derivation(ISSUED_PAN, "0107"),
    )["AuthRequestCryptogram"]
    assert len(arqc) == 16, f"ARQC {arqc!r} is not 8 bytes of hex"

    def verify(pan, atc):
        return data.verify_auth_request_cryptogram(
            KeyIdentifier=key_arn,
            TransactionData=TERMINAL_DATA,
            AuthRequestCryptogram=arqc,
            MajorKeyDerivationMode="EMV_OPTION_A",
            SessionKeyDerivationAttributes=_derivation(pan, atc),
        )

    ok = verify(ISSUED_PAN, "0107")
    assert ok["KeyArn"] == key_arn, f"verify reported KeyArn {ok['KeyArn']!r}"

    for label, pan, atc in (("another PAN", OTHER_PAN, "0107"), ("the next counter", ISSUED_PAN, "0108")):
        err = _refusal(lambda p=pan, a=atc: verify(p, a))
        got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
        assert got == FAILED, f"verifying with {label} answered {got!r}"
        assert err.response.get("Reason") == "INVALID_AUTH_REQUEST_CRYPTOGRAM", (
            f"verifying with {label} gave Reason {err.response.get('Reason')!r}"
        )

    again = verify(ISSUED_PAN, "0107")
    assert again["KeyCheckValue"] == ok["KeyCheckValue"], (
        f"KeyCheckValue moved from {ok['KeyCheckValue']!r} to {again['KeyCheckValue']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
