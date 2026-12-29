"""verify-pin-data-pin-block-over-32-chars-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-pin-data-pin-block-over-32-chars-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

CARD = "4000001234567899"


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


def _make_key(ctx, pc, algorithm: str, usage: str, modes: dict) -> tuple[str, str]:
    """A new key's ARN and check value, its deletion registered at once."""
    key = pc.create_key(
        Exportable=True,
        KeyAttributes={"KeyAlgorithm": algorithm, "KeyClass": "SYMMETRIC_KEY",
                       "KeyUsage": usage, "KeyModesOfUse": modes},
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-pinblk-")}],
    )["Key"]
    arn = key["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=arn: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    kcv = key["KeyCheckValue"]
    assert re.fullmatch(r"[0-9A-F]{6}", kcv), f"a new {algorithm} key's check value was {kcv!r}"
    return _key_arn(ctx, arn), kcv


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyPinData accepts a 32-character ISO format 4 PIN block, the documented maximum, and
    refuses the same block with one more character with ValidationException.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    pvk, pvk_kcv = _make_key(ctx, pc, "TDES_2KEY", "TR31_V2_VISA_PIN_VERIFICATION_KEY",
                    {"Generate": True, "Verify": True})
    pek, pek_kcv = _make_key(ctx, pc, "AES_128", "TR31_P0_PIN_ENCRYPTION_KEY",
                    {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True})
    assert pvk != pek, "two keys created in turn were given the same ARN"

    issued = data.generate_pin_data(
        GenerationKeyIdentifier=pvk, EncryptionKeyIdentifier=pek, PrimaryAccountNumber=CARD,
        PinBlockFormat="ISO_FORMAT_4", GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": 1}},
    )
    block = issued["EncryptedPinBlock"]
    pvv = issued["PinData"]["VerificationValue"]
    assert re.fullmatch(r"[0-9A-F]{32}", block), (
        f"an ISO format 4 block under an AES PEK was not 32 hex digits: {block!r}"
    )
    assert len(pvv) == 4 and pvv.isdigit(), f"the Visa PVV was {pvv!r}"

    def verify(pin_block: str) -> dict:
        return data.verify_pin_data(
            VerificationKeyIdentifier=pvk, EncryptionKeyIdentifier=pek,
            VerificationAttributes={"VisaPin": {"PinVerificationKeyIndex": 1, "VerificationValue": pvv}},
            EncryptedPinBlock=pin_block, PrimaryAccountNumber=CARD, PinBlockFormat="ISO_FORMAT_4",
        )

    ok = verify(block)
    assert (ok["VerificationKeyArn"], ok["EncryptionKeyArn"]) == (pvk, pek), (
        "the verification reported key ARNs other than the PVK and PEK it was given"
    )
    kcvs = (ok["VerificationKeyCheckValue"], ok["EncryptionKeyCheckValue"])
    assert kcvs == (pvk_kcv, pek_kcv), (
        f"the verification reported KCVs {kcvs!r}, the keys were created with {(pvk_kcv, pek_kcv)!r}"
    )

    got = _refused(lambda: verify(block + "0"))
    expected = (
        "ValidationException",
        "1 validation error detected. Value with length 33 at '/EncryptedPinBlock' failed to "
        "satisfy constraint: Member must have length between 16 and 32, inclusive",
    )
    assert got == expected, f"a 33-char PIN block gave {got!r}, expected {expected!r}"

    again = verify(block)
    assert again["EncryptionKeyCheckValue"] == pek_kcv, (
        f"re-verifying after the refusal reported PEK KCV {again['EncryptionKeyCheckValue']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
