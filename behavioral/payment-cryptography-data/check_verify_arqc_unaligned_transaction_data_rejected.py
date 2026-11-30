"""verify-arqc-unaligned-transaction-data-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-arqc-unaligned-transaction-data-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

PAN = "5413330089020011"
# 29 bytes of terminal data (amount, country, TVR, currency, date, type, unpredictable number).
TERMINAL_DATA = "000000001500000000000000084000000000000840251121004F8A2C91"
# The same data with ISO 9797-1 method 2 padding up to a whole number of 8-byte blocks.
PADDED = TERMINAL_DATA + "800000"
SESSION = {"Mastercard": {
    "PrimaryAccountNumber": PAN,
    "PanSequenceNumber": "00",
    "ApplicationTransactionCounter": "0007",
    "UnpredictableNumber": "4F8A2C91",
}}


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


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyAuthRequestCryptogram takes transaction data in whole 8-byte blocks: the padded data
    verifies its ARQC and yields an ARPC, while the unpadded data is refused.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    imk_ac = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
            "KeyModesOfUse": {"DeriveKey": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-arqc-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda: pc.delete_key(KeyIdentifier=imk_ac, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))

    arqc = data.generate_auth_request_cryptogram(
        KeyIdentifier=imk_ac,
        TransactionData=PADDED,
        MajorKeyDerivationMode="EMV_OPTION_A",
        SessionKeyDerivationAttributes=SESSION,
    )["AuthRequestCryptogram"]

    def verify(transaction_data: str) -> dict:
        return data.verify_auth_request_cryptogram(
            KeyIdentifier=imk_ac,
            TransactionData=transaction_data,
            AuthRequestCryptogram=arqc,
            MajorKeyDerivationMode="EMV_OPTION_A",
            SessionKeyDerivationAttributes=SESSION,
            AuthResponseAttributes={"ArpcMethod1": {"AuthResponseCode": "3030"}},
        )

    ok = verify(PADDED)
    arpc = ok.get("AuthResponseValue", "")
    assert len(arpc) == 16 and all(c in "0123456789ABCDEFabcdef" for c in arpc), (
        f"expected a 16-hex ARPC from method 1, got {arpc!r}"
    )

    err = _refusal(lambda: verify(TERMINAL_DATA))
    got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
    expected = ("ValidationException", "TransactionData should be of length multiple of 16.")
    assert got == expected, f"verifying over unpadded transaction data gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
