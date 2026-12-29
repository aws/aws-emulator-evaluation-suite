"""verify-dcvv-transaction-counter-over-four-chars-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-dcvv-transaction-counter-over-four-chars-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

CARD = "4761739001010119"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_arn(ctx, arn: str) -> str:
    """``arn`` once it is shaped as a payment cryptography key ARN of this account and Region."""
    shape = rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/[0-9a-z]{{16,64}}"
    assert re.fullmatch(shape, arn), (
        f"a new key's ARN ({len(arn)} chars) is not a key ARN of this account and Region"
    )
    return arn


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _dcvv_inputs(counter: str) -> dict:
    return {"DynamicCardVerificationValue": {
        "PanSequenceNumber": "01",
        "CardExpiryDate": "0930",
        "ServiceCode": "201",
        "ApplicationTransactionCounter": counter,
    }}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dCVV verifies with a 4-character ApplicationTransactionCounter and a different dCVV does
    not; a 2-character counter is refused as not 4 long and a 5-character one as over the maximum.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    created = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_E6_EMV_MKEY_OTHER",
            "KeyModesOfUse": {"DeriveKey": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-dcvv-")}],
    )["Key"]
    imk = created["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=imk: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    _key_arn(ctx, imk)
    kcv = created["KeyCheckValue"]
    assert re.fullmatch(r"[0-9A-F]{6}", kcv), f"the new key's check value was {kcv!r}, not 6 hex digits"

    def generate(counter: str) -> str:
        return data.generate_card_validation_data(
            KeyIdentifier=imk, PrimaryAccountNumber=CARD,
            GenerationAttributes=_dcvv_inputs(counter),
        )["ValidationData"]

    def verify(counter: str, value: str) -> dict:
        return data.verify_card_validation_data(
            KeyIdentifier=imk, PrimaryAccountNumber=CARD, ValidationData=value,
            VerificationAttributes=_dcvv_inputs(counter),
        )

    at_max = generate("3A7C")
    assert len(at_max) == 3 and at_max.isdigit(), f"dCVV for a 4-char counter was {at_max!r}"
    ok = verify("3A7C", at_max)
    assert ok["KeyArn"] == imk, "the verification named a key other than the one it was given"
    assert ok["KeyCheckValue"] == kcv, (
        f"the verification reported KCV {ok['KeyCheckValue']!r}, the key was created with {kcv!r}"
    )

    wrong = f"{(int(at_max) + 1) % 1000:03d}"
    try:
        verify("3A7C", wrong)
    except ClientError as exc:
        mismatch = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                    exc.response.get("Reason"))
    else:
        raise AssertionError(f"a dCVV of {wrong!r} verified where {at_max!r} was generated")
    assert mismatch == (
        "VerificationFailedException", "Card validation data verification failed.", "INVALID_VALIDATION_DATA",
    ), f"a dCVV off by one gave {mismatch!r}"

    short = _refused(lambda: verify("7C", at_max))
    assert short == ("ValidationException", "ApplicationTransactionCounter should be of length 4."), (
        f"a 2-char counter gave {short!r}"
    )

    got = _refused(lambda: verify("13A7C", at_max))
    expected = (
        "ValidationException",
        "1 validation error detected. Value with length 5 at "
        "'/VerificationAttributes/DynamicCardVerificationValue/ApplicationTransactionCounter' "
        "failed to satisfy constraint: Member must have length between 2 and 4, inclusive",
    )
    assert got == expected, f"a 5-char counter gave {got!r}, expected {expected!r}"

    again = verify("3A7C", at_max)
    assert again["KeyCheckValue"] == kcv, (
        f"the same verification after the refusal reported KCV {again['KeyCheckValue']!r}, "
        f"the key was created with {kcv!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
