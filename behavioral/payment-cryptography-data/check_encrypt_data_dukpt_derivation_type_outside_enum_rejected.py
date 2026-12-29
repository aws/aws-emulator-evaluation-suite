"""encrypt-data-dukpt-derivation-type-outside-enum-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "encrypt-data-dukpt-derivation-type-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

KSN = "FFFF9876543210E00008"
CLEAR = "4E6F7468696E6720746F2073656521AA"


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


def _dukpt(derivation: str) -> dict:
    return {"Dukpt": {
        "KeySerialNumber": KSN,
        "Mode": "CBC",
        "DukptKeyDerivationType": derivation,
    }}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DUKPT EncryptData under a TDES BDK accepts DukptKeyDerivationType TDES_2KEY and round-trips,
    while a value outside the DukptDerivationType enum is refused with ValidationException.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    bdk = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_B0_BASE_DERIVATION_KEY",
            "KeyModesOfUse": {"DeriveKey": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-dukpt-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=bdk: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    _key_arn(ctx, bdk)

    def encrypt(derivation: str) -> dict:
        return data.encrypt_data(
            KeyIdentifier=bdk, PlainText=CLEAR, EncryptionAttributes=_dukpt(derivation),
        )

    first = encrypt("TDES_2KEY")
    cipher = first["CipherText"]
    assert len(cipher) == len(CLEAR) and cipher.upper() != CLEAR, (
        f"a 16-byte DUKPT CBC encryption returned {cipher!r}"
    )
    back = data.decrypt_data(
        KeyIdentifier=bdk, CipherText=cipher, DecryptionAttributes=_dukpt("TDES_2KEY"),
    )["PlainText"]
    assert back.upper() == CLEAR, f"decrypting under the same KSN gave {back!r}, expected {CLEAR!r}"

    got = _refused(lambda: encrypt("TDES_4KEY"))
    expected = (
        "ValidationException",
        "1 validation error detected. Value at '/EncryptionAttributes/Dukpt/DukptKeyDerivationType' "
        "failed to satisfy constraint: Member must satisfy enum value set: "
        "[TDES_2KEY, TDES_3KEY, AES_128, AES_192, AES_256]",
    )
    assert got == expected, f"derivation type TDES_4KEY gave {got!r}, expected {expected!r}"

    second = encrypt("TDES_2KEY")["CipherText"]
    assert second == cipher, (
        f"the same KSN, IV and plaintext encrypted to {second!r} after the refusal, first {cipher!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
