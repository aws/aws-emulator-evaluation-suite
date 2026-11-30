"""emv-pin-change-mac-swapped-master-keys-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "emv-pin-change-mac-swapped-master-keys-rejected"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

PAN = "5413330089604111"
# An issuer script PIN CHANGE/UNBLOCK command header; the service appends the PIN block.
APDU = "8424000210A1B2C3D4E5F60718293A4B"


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


def _key(ctx, usage: str, modes: dict) -> str:
    """The ARN of a new TDES_2KEY key with ``usage`` and ``modes``, deleted at cleanup."""
    pc = ctx.client("payment-cryptography")
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-pinchg-")}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda: pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3), "ResourceNotFoundException",
    ))
    return arn


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateMacEmvPinChange MACs an issuer script under the IMK-SMI and protects the PIN under
    the IMK-SMC; with the two issuer keys exchanged, the same request is refused.
    """
    data = ctx.client("payment-cryptography-data")
    pvk = _key(ctx, "TR31_V2_VISA_PIN_VERIFICATION_KEY", {"Generate": True, "Verify": True})
    pek = _key(ctx, "TR31_P0_PIN_ENCRYPTION_KEY",
               {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True})
    smi = _key(ctx, "TR31_E2_EMV_MKEY_INTEGRITY", {"NoRestrictions": True})
    smc = _key(ctx, "TR31_E1_EMV_MKEY_CONFIDENTIALITY", {"DeriveKey": True})

    new_pin = data.generate_pin_data(
        GenerationKeyIdentifier=pvk,
        EncryptionKeyIdentifier=pek,
        PrimaryAccountNumber=PAN,
        PinBlockFormat="ISO_FORMAT_0",
        GenerationAttributes={"VisaPin": {"PinVerificationKeyIndex": 1}},
    )
    block = new_pin["EncryptedPinBlock"]
    derivation = {"Emv2000": {
        "MajorKeyDerivationMode": "EMV_OPTION_A",
        "PrimaryAccountNumber": PAN,
        "PanSequenceNumber": "01",
        "ApplicationTransactionCounter": "002A",
    }}

    def pin_change(integrity: str, confidentiality: str) -> dict:
        return data.generate_mac_emv_pin_change(
            NewPinPekIdentifier=pek,
            NewEncryptedPinBlock=block,
            PinBlockFormat="ISO_FORMAT_0",
            SecureMessagingIntegrityKeyIdentifier=integrity,
            SecureMessagingConfidentialityKeyIdentifier=confidentiality,
            MessageData=APDU,
            DerivationMethodAttributes=derivation,
        )

    ok = pin_change(smi, smc)
    arns = (ok["NewPinPekArn"], ok["SecureMessagingIntegrityKeyArn"],
            ok["SecureMessagingConfidentialityKeyArn"])
    assert arns == (pek, smi, smc), "the pin change reported key ARNs other than the three it was given"
    assert len(ok["Mac"]) in (8, 16) and all(c in "0123456789ABCDEFabcdef" for c in ok["Mac"]), (
        f"expected an 8- or 16-hex issuer script MAC, got {ok['Mac']!r}"
    )
    assert ok["EncryptedPinBlock"] != block, (
        "the script PIN block equals the incoming PEK block; it must be re-protected under the SMC"
    )

    err = _refusal(lambda: pin_change(smc, smi))
    got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
    # The integrity position is validated first, so the refusal names the IMK-SMC placed there.
    expected = ("ValidationException", f"KeyUsage of the input key {smc} is invalid for the operation.")
    assert got == expected, f"exchanging the IMK-SMI and IMK-SMC gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
