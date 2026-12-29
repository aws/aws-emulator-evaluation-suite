"""re-encrypt-data-symmetric-to-symmetric-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "re-encrypt-data-symmetric-to-symmetric-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

# Two TDES blocks: ReEncryptData takes at least 16 bytes of ciphertext.
RECORD_HEX = "0000000014500840" + "4111111111111111"
ECB = {"Symmetric": {"Mode": "ECB"}}
DUKPT = {"Dukpt": {"KeySerialNumber": "FFFF4D2C1B0A99E00003", "Mode": "ECB"}}
DATA_MODES = {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True}


def _teardown(undo, *not_found: str):
    """A cleanup where only the key's own not-found code means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_arn_shaped(ctx, arn: str) -> bool:
    """A payment-cryptography key ARN in this check's own account and Region."""
    pattern = rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-z]{{16,64}}"
    return re.fullmatch(pattern, arn) is not None


def _tdes_key(ctx, pc, usage: str, modes: dict) -> dict:
    key = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    ctx.on_cleanup(
        _teardown(lambda a=key["KeyArn"]: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3),
                  "ResourceNotFoundException")
    )
    assert _key_arn_shaped(ctx, key["KeyArn"]), (
        f"CreateKey returned a KeyArn of length {len(key['KeyArn'])} not in key ARN form"
    )
    assert re.fullmatch(r"[0-9A-Fa-f]{4,16}", key["KeyCheckValue"]), (
        f"CreateKey returned KeyCheckValue {key['KeyCheckValue']!r}, not 4 to 16 hex characters"
    )
    return key


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReEncryptData refuses to move symmetric ciphertext to another symmetric data key with
    ValidationException, while the same ciphertext moves to a DUKPT BDK that then decrypts it.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/crypto-ops-validkeys-ops.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    source_key = _tdes_key(ctx, pc, "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", DATA_MODES)["KeyArn"]
    other_key = _tdes_key(ctx, pc, "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", DATA_MODES)["KeyArn"]
    bdk = _tdes_key(ctx, pc, "TR31_B0_BASE_DERIVATION_KEY", {"DeriveKey": True})
    assert len({source_key, other_key, bdk["KeyArn"]}) == 3, "CreateKey returned one ARN for distinct keys"

    source = data.encrypt_data(
        KeyIdentifier=source_key, PlainText=RECORD_HEX, EncryptionAttributes=ECB
    )["CipherText"]
    assert len(source) == len(RECORD_HEX), f"two TDES blocks encrypted to {source!r}"

    def move(outgoing, attrs):
        return data.re_encrypt_data(
            IncomingKeyIdentifier=source_key, OutgoingKeyIdentifier=outgoing, CipherText=source,
            IncomingEncryptionAttributes=ECB, OutgoingEncryptionAttributes=attrs,
        )

    got = _refused(lambda: move(other_key, ECB))
    assert got == ("ValidationException", f"KeyUsage of the input key {source_key} is invalid for the operation."), (
        f"ReEncryptData from one symmetric data key to another gave {got!r}"
    )

    moved = move(bdk["KeyArn"], DUKPT)
    assert moved["KeyArn"] == bdk["KeyArn"], f"ReEncryptData answered for {moved['KeyArn']!r}"
    assert moved["KeyCheckValue"] == bdk["KeyCheckValue"], (
        f"ReEncryptData named KCV {moved['KeyCheckValue']!r}, the BDK's is {bdk['KeyCheckValue']!r}"
    )
    # ECB under the KSN's derived key: the moved ciphertext is what direct DUKPT encryption gives.
    direct = data.encrypt_data(
        KeyIdentifier=bdk["KeyArn"], PlainText=RECORD_HEX, EncryptionAttributes=DUKPT
    )["CipherText"]
    assert moved["CipherText"].upper() == direct.upper(), (
        f"ReEncryptData gave {moved['CipherText']!r}, DUKPT EncryptData of the record gave {direct!r}"
    )
    plain = data.decrypt_data(
        KeyIdentifier=bdk["KeyArn"], CipherText=moved["CipherText"], DecryptionAttributes=DUKPT
    )["PlainText"]
    assert plain.upper() == RECORD_HEX, f"the moved ciphertext decrypted to {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
