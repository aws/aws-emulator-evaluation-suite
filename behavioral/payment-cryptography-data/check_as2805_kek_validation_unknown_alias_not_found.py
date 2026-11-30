"""as2805-kek-validation-unknown-alias-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "as2805-kek-validation-unknown-alias-not-found"
GROUP = "validation"
SERVICES = ["payment-cryptography-data"]

_REQUEST = {"KekValidationRequest": {"DeriveKeyAlgorithm": "TDES_2KEY"}}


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


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A KEK validation addressed by alias resolves the alias to its key; a sibling alias
    name that was never created is refused as not found, naming the alias it could not find.
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    kek = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "TDES_2KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_K0_KEY_ENCRYPTION_KEY",
            "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
        },
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-kekalias-")}],
    )["Key"]
    kek_arn = kek["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda: pc.delete_key(KeyIdentifier=kek_arn, DeleteKeyInDays=3),
        "ResourceNotFoundException",
    ))

    alias = "alias/" + ctx.unique_name("sim2real-kek-")
    pc.create_alias(AliasName=alias, KeyArn=kek_arn)
    ctx.on_cleanup(_teardown(lambda: pc.delete_alias(AliasName=alias), "ResourceNotFoundException"))

    via_alias = data.generate_as2805_kek_validation(
        KeyIdentifier=alias, KekValidationType=_REQUEST, RandomKeySendVariantMask="VARIANT_MASK_82C0",
    )
    assert via_alias["KeyArn"] == kek_arn, "the alias resolved to a key other than the one it names"
    assert via_alias["KeyCheckValue"] == kek["KeyCheckValue"], (
        f"KCV through the alias {via_alias['KeyCheckValue']!r}, the key's is {kek['KeyCheckValue']!r}"
    )

    unknown = alias + "-absent"
    err = _refusal(lambda: data.generate_as2805_kek_validation(
        KeyIdentifier=unknown, KekValidationType=_REQUEST, RandomKeySendVariantMask="VARIANT_MASK_82C0",
    ))
    got = (
        err.response["Error"]["Code"],
        err.response["Error"].get("Message", ""),
        err.response.get("ResourceId"),
    )
    # The refusal carries no message and names the alias qualified by the caller's account.
    expected = ("ResourceNotFoundException", "", f"{ctx.account}/{unknown}")
    assert got == expected, f"validation through an unknown alias gave {got!r}, expected {expected!r}"

    names = {a["AliasName"] for page in pc.get_paginator("list_aliases").paginate(KeyArn=kek_arn)
             for a in page["Aliases"]}
    assert names == {alias}, f"the key's aliases are {sorted(names)!r}, expected only the one created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
