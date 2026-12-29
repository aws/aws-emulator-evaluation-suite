"""data-plane-calls-through-keyless-alias-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-plane-calls-through-keyless-alias-rejected"
GROUP = "key-identifiers"
SERVICES = ["payment-cryptography"]

_HEX = "00112233445566778899AABBCCDDEEFF"


def _refusal(fn) -> tuple[str, str, dict]:
    """The code, message and extra members ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        extra = {k: v for k, v in exc.response.items() if k not in ("Error", "ResponseMetadata")}
        return err["Code"], err.get("Message", ""), extra
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A data-plane call through an existing alias with no key, by name or ARN, is a
    ValidationException, distinct from the ResourceNotFoundException an absent alias gets.
    """
    pc = ctx.client("payment-cryptography")
    pcd = ctx.client("payment-cryptography-data")
    alias = "alias/" + ctx.unique_name("sim2real-pcdp-")

    made = pc.create_alias(AliasName=alias)["Alias"]
    ctx.on_cleanup(_teardown(lambda a=alias: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    assert made == {"AliasName": alias}, f"CreateAlias without a key answered {made!r}"

    # Positive control: the alias resolves on the control plane and carries no key.
    read = pc.get_alias(AliasName=alias)["Alias"]
    assert read == {"AliasName": alias}, f"GetAlias of the keyless alias answered {read!r}"

    # A name that was never created is not found, and the refusal names it under the account.
    absent = alias + "-absent"
    missing = _refusal(lambda: pcd.encrypt_data(
        KeyIdentifier=absent, PlainText=_HEX,
        EncryptionAttributes={"Symmetric": {"Mode": "ECB"}},
    ))
    assert missing == ("ResourceNotFoundException", "", {"ResourceId": f"{ctx.account}/{absent}"}), (
        f"EncryptData via an alias that was never created was refused with {missing!r}"
    )

    alias_arn = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:{alias}"
    for ident in (alias, alias_arn):
        enc = _refusal(lambda i=ident: pcd.encrypt_data(
            KeyIdentifier=i, PlainText=_HEX,
            EncryptionAttributes={"Symmetric": {"Mode": "ECB"}},
        ))
        text = "Invalid request for operation EncryptData"
        assert enc == ("ValidationException", text, {"message": text}), (
            f"EncryptData via the keyless alias {ident!r} was refused with {enc!r}"
        )
        mac = _refusal(lambda i=ident: pcd.generate_mac(
            KeyIdentifier=i, MessageData=_HEX,
            GenerationAttributes={"Algorithm": "CMAC"},
        ))
        text = "Invalid request for operation GenerateMac"
        assert mac == ("ValidationException", text, {"message": text}), (
            f"GenerateMac via the keyless alias {ident!r} was refused with {mac!r}"
        )

    after = pc.get_alias(AliasName=alias)["Alias"]
    assert after == {"AliasName": alias}, f"after the refusals GetAlias answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
