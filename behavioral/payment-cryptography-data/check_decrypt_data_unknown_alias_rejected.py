"""decrypt-data-unknown-alias-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "decrypt-data-unknown-alias-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

SECRET_HEX = "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
IV_HEX = "000102030405060708090A0B0C0D0E0F"


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, object]:
    """(code, message, ResourceId) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("ResourceId")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DecryptData through an alias that does not exist is refused as not found and returns no
    plaintext; once CreateAlias binds that name to the key, the identical call decrypts.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_DecryptData.html
    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-managealias.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    key = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "AES_128",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    key_arn = key["KeyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=key_arn: pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3),
            "ResourceNotFoundException",
        )
    )

    attrs = {"Symmetric": {"Mode": "CBC", "InitializationVector": IV_HEX}}
    sealed = data.encrypt_data(KeyIdentifier=key_arn, PlainText=SECRET_HEX, EncryptionAttributes=attrs)
    ciphertext = sealed["CipherText"]
    assert ciphertext.upper() != SECRET_HEX, f"ciphertext equals the plaintext: {ciphertext!r}"

    # Positive control: the key itself decrypts the ciphertext.
    direct = data.decrypt_data(KeyIdentifier=key_arn, CipherText=ciphertext, DecryptionAttributes=attrs)
    assert direct["PlainText"].upper() == SECRET_HEX, (
        f"decrypting by key ARN returned {direct['PlainText']!r}, expected {SECRET_HEX!r}"
    )

    alias = "alias/" + ctx.unique_name("sim2real-pcd-decalias-")

    def through_alias():
        return data.decrypt_data(KeyIdentifier=alias, CipherText=ciphertext, DecryptionAttributes=attrs)

    code, message, resource = _refusal(through_alias)
    assert (code, message) == ("ResourceNotFoundException", ""), (
        f"decrypting through an alias that does not exist gave {(code, message)!r}"
    )
    # The not-found answer names the alias qualified by the caller's account.
    assert resource == f"{ctx.account}/{alias}", (
        f"the refusal named resource {resource!r}, expected the account-qualified alias"
    )

    absent_code, absent_message, _ = _refusal(lambda: pc.get_alias(AliasName=alias))
    assert (absent_code, absent_message) == ("ResourceNotFoundException", ""), (
        f"the refused decrypt left the alias readable: {(absent_code, absent_message)!r}"
    )

    made = pc.create_alias(AliasName=alias, KeyArn=key_arn)["Alias"]
    ctx.on_cleanup(
        _teardown(lambda name=alias: pc.delete_alias(AliasName=name), "ResourceNotFoundException")
    )
    assert made.get("KeyArn") == key_arn, "CreateAlias answered a KeyArn other than the key it was given"

    opened = through_alias()
    assert opened["PlainText"].upper() == SECRET_HEX, (
        f"decrypting through the bound alias returned {opened['PlainText']!r}, expected {SECRET_HEX!r}"
    )
    assert opened["KeyArn"] == key_arn, (
        f"the bound alias resolved to a key ARN of length {len(opened['KeyArn'])}, not the key it names"
    )
    assert opened["KeyCheckValue"] == key["KeyCheckValue"], (
        f"KeyCheckValue {opened['KeyCheckValue']!r} differs from the key's {key['KeyCheckValue']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
