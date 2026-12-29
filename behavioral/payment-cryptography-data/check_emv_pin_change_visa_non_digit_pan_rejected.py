"""emv-pin-change-visa-non-digit-pan-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "emv-pin-change-visa-non-digit-pan-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

CARD = "4111110000000076"
# The PIN CHANGE/UNBLOCK script command header the issuer script carries.
SCRIPT = "8424000210C0FFEE1234567890ABCDEF"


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


def _tdes_key(ctx, pc, usage: str, modes: dict) -> str:
    """A new TDES_2KEY key's ARN, its deletion registered at once."""
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={"KeyAlgorithm": "TDES_2KEY", "KeyClass": "SYMMETRIC_KEY",
                       "KeyUsage": usage, "KeyModesOfUse": modes},
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-visapc-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda k=arn: pc.delete_key(KeyIdentifier=k, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    return _key_arn(ctx, arn)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Visa-derived EMV PIN change MAC is generated for an all-digit PAN, and a PAN holding a
    letter is refused with ValidationException on the Visa PrimaryAccountNumber pattern.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    pvk = _tdes_key(ctx, pc, "TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    pek = _tdes_key(ctx, pc, "TR31_P0_PIN_ENCRYPTION_KEY",
                    {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True})
    integrity = _tdes_key(ctx, pc, "TR31_E2_EMV_MKEY_INTEGRITY", {"DeriveKey": True})
    confidentiality = _tdes_key(ctx, pc, "TR31_E1_EMV_MKEY_CONFIDENTIALITY", {"DeriveKey": True})
    cryptogram_key = _tdes_key(ctx, pc, "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS", {"DeriveKey": True})
    assert len({pvk, pek, integrity, confidentiality, cryptogram_key}) == 5, (
        "five keys created in turn did not get five distinct ARNs"
    )

    pin_block = data.generate_pin_data(
        GenerationKeyIdentifier=pvk, EncryptionKeyIdentifier=pek, PrimaryAccountNumber=CARD,
        PinBlockFormat="ISO_FORMAT_0", GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": 1}},
    )["EncryptedPinBlock"]

    def pin_change(pan: str, counter: str = "00B1") -> dict:
        return data.generate_mac_emv_pin_change(
            NewPinPekIdentifier=pek, NewEncryptedPinBlock=pin_block, PinBlockFormat="ISO_FORMAT_0",
            SecureMessagingIntegrityKeyIdentifier=integrity,
            SecureMessagingConfidentialityKeyIdentifier=confidentiality,
            MessageData=SCRIPT,
            DerivationMethodAttributes={"Visa": {
                "MajorKeyDerivationMode": "EMV_OPTION_A",
                "PrimaryAccountNumber": pan,
                "PanSequenceNumber": "00",
                "ApplicationTransactionCounter": counter,
                "AuthorizationRequestKeyIdentifier": cryptogram_key,
            }},
        )

    ok = pin_change(CARD)
    mac = ok["Mac"]
    assert re.fullmatch(r"[0-9A-F]{16}", mac), f"the issuer script MAC was {mac!r}, not 16 hex digits"
    derived = ok["VisaAmexDerivationOutputs"]["AuthorizationRequestKeyArn"]
    assert derived == cryptogram_key, (
        f"the Visa derivation named cryptogram key {derived!r}, not the one it was given"
    )

    lettered = CARD[:-1] + "A"
    got = _refused(lambda: pin_change(lettered))
    expected = (
        "ValidationException",
        "1 validation error detected. Value at "
        "'/DerivationMethodAttributes/Visa/PrimaryAccountNumber' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: ^[0-9]+$",
    )
    assert got == expected, f"a PAN ending in a letter gave {got!r}, expected {expected!r}"

    other_counter = pin_change(CARD, "00B2")["Mac"]
    assert re.fullmatch(r"[0-9A-F]{16}", other_counter) and other_counter != mac, (
        f"the next transaction counter's session keys gave MAC {other_counter!r}, the first {mac!r}"
    )

    again = pin_change(CARD)["Mac"]
    assert again == mac, f"the same pin change after the refusal gave MAC {again!r}, first {mac!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
