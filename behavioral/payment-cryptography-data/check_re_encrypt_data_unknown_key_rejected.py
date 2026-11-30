"""re-encrypt-data-unknown-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "re-encrypt-data-unknown-key-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

RECORD = "0123456789ABCDEF5A5A5A5A12345678"
TERMINAL_KSN = "FFFF0011223344E00005"
ABSENT_INCOMING = "absentincoming00"
ABSENT_OUTGOING = "absentoutgoing00"


def _refusal(call):
    """The ClientError ``call`` raises; a success raises AssertionError naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, but a refusal was expected: {answer!r}")


def _key(ctx, pc, usage, modes):
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"]

    def drop(key_arn=arn):
        try:
            pc.delete_key(KeyIdentifier=key_arn, DeleteKeyInDays=3)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReEncryptData naming an incoming or outgoing key that does not exist answers 404
    ResourceNotFoundException whose ResourceId is that side's key; with both keys real it re-encrypts.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    bdk = _key(ctx, pc, "TR31_B0_BASE_DERIVATION_KEY", {"DeriveKey": True})
    dek = _key(
        ctx, pc, "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
        {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
    )
    dukpt = {"Dukpt": {"KeySerialNumber": TERMINAL_KSN, "Mode": "ECB"}}
    ecb = {"Symmetric": {"Mode": "ECB"}}
    sealed = data.encrypt_data(KeyIdentifier=bdk, PlainText=RECORD, EncryptionAttributes=dukpt)["CipherText"]

    def reencrypt(incoming, outgoing):
        return data.re_encrypt_data(
            IncomingKeyIdentifier=incoming,
            OutgoingKeyIdentifier=outgoing,
            CipherText=sealed,
            IncomingEncryptionAttributes=dukpt,
            OutgoingEncryptionAttributes=ecb,
        )

    prefix = bdk.rsplit("/", 1)[0] + "/"
    for side, incoming, outgoing, missing in (
        ("incoming", prefix + ABSENT_INCOMING, dek, prefix + ABSENT_INCOMING),
        ("outgoing", bdk, prefix + ABSENT_OUTGOING, prefix + ABSENT_OUTGOING),
    ):
        err = _refusal(lambda i=incoming, o=outgoing: reencrypt(i, o))
        got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
        assert got == ("ResourceNotFoundException", ""), f"an unknown {side} key answered {got!r}"
        assert err.response["ResponseMetadata"]["HTTPStatusCode"] == 404, (
            f"an unknown {side} key answered HTTP {err.response['ResponseMetadata']['HTTPStatusCode']!r}"
        )
        assert err.response.get("ResourceId") == missing, (
            f"an unknown {side} key gave ResourceId {err.response.get('ResourceId')!r}, "
            f"expected the {side} key ARN that was requested"
        )

    moved = reencrypt(bdk, dek)
    assert moved["KeyArn"] == dek, f"ReEncryptData reported KeyArn {moved['KeyArn']!r}"
    opened = data.decrypt_data(KeyIdentifier=dek, CipherText=moved["CipherText"], DecryptionAttributes=ecb)
    assert opened["PlainText"].upper() == RECORD, (
        f"decrypting the re-encrypted record gave {opened['PlainText']!r}, expected {RECORD!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
