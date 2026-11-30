"""re-encrypt-data-decrypt-only-outgoing-key-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "re-encrypt-data-decrypt-only-outgoing-key-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

CLEAR = "0F1E2D3C4B5A6978"
SERIAL = "A1B2C3D4E5F600000007"
VALID_KEYS_DOC = "https://docs.aws.amazon.com/payment-cryptography/latest/userguide/crypto-ops-validkeys-ops.html"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_arn_shaped(ctx, arn: str) -> str:
    """``arn`` after asserting it is a key ARN of this account and Region."""
    pattern = (
        rf"arn:aws:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}"
    )
    assert re.fullmatch(pattern, arn), (
        f"a key ARN of {len(arn)} chars is not a key ARN of this account and Region"
    )
    return arn


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tdes_key(ctx, pc, usage: str, modes: dict) -> str:
    """A fresh TDES double-length key of ``usage`` and ``modes``, deleted at cleanup."""
    arn = _key_arn_shaped(ctx, pc.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyUsage": usage,
            "KeyClass": "SYMMETRIC_KEY",
            "KeyAlgorithm": "TDES_2KEY",
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"])
    ctx.on_cleanup(_teardown(
        lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3), "ResourceNotFoundException"
    ))
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ReEncryptData moves DUKPT ciphertext under a full-mode data key, which decrypts it back, and
    refuses an outgoing key whose modes of use allow only Decrypt and Unwrap with ValidationException.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_ReEncryptData.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    bdk = _tdes_key(ctx, pc, "TR31_B0_BASE_DERIVATION_KEY", {"DeriveKey": True})
    target = _tdes_key(
        ctx, pc, "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
        {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
    )
    receive_only = _tdes_key(
        ctx, pc, "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", {"Decrypt": True, "Unwrap": True}
    )
    incoming = {"Dukpt": {"KeySerialNumber": SERIAL, "Mode": "ECB"}}
    outgoing = {"Symmetric": {"Mode": "ECB"}}

    sealed = data.encrypt_data(
        KeyIdentifier=bdk, PlainText=CLEAR, EncryptionAttributes=incoming
    )["CipherText"]

    moved = data.re_encrypt_data(
        IncomingKeyIdentifier=bdk, OutgoingKeyIdentifier=target, CipherText=sealed,
        IncomingEncryptionAttributes=incoming, OutgoingEncryptionAttributes=outgoing,
    )
    assert moved["KeyArn"] == target, "ReEncryptData reported a key other than the outgoing key"
    opened = data.decrypt_data(
        KeyIdentifier=target, CipherText=moved["CipherText"], DecryptionAttributes=outgoing
    )["PlainText"]
    assert opened.upper() == CLEAR, (
        f"decrypting the re-encrypted data under the outgoing key gave {opened!r}, expected {CLEAR!r}"
    )

    got = _refused(lambda: data.re_encrypt_data(
        IncomingKeyIdentifier=bdk, OutgoingKeyIdentifier=receive_only, CipherText=sealed,
        IncomingEncryptionAttributes=incoming, OutgoingEncryptionAttributes=outgoing,
    ))
    want = (
        "ValidationException",
        f"KeyModesOfUse of the input key {receive_only} is invalid for the operation. Refer to "
        f"{VALID_KEYS_DOC} for valid key modes of use for this operation.",
    )
    assert got == want, (
        f"ReEncryptData to a Decrypt+Unwrap key answered "
        f"{(got[0], got[1].replace(receive_only, '<outgoing ARN>'))!r}, expected "
        f"{(want[0], want[1].replace(receive_only, '<outgoing ARN>'))!r}"
    )

    modes = pc.get_key(KeyIdentifier=receive_only)["Key"]["KeyAttributes"]["KeyModesOfUse"]
    assert modes.get("Encrypt") is False and modes.get("Decrypt") is True, (
        f"the refused outgoing key now reads modes {modes!r}; the refusal must leave them unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
