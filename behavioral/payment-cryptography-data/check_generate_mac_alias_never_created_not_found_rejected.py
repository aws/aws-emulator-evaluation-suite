"""generate-mac-alias-never-created-not-found-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-mac-alias-never-created-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

MESSAGE_HEX = "7061796d656e742d6d6163"
HMAC_ATTRS = {"Algorithm": "HMAC"}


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


def _refusal(fn) -> dict:
    """The error response ``fn`` raises; a success raises AssertionError naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GenerateMac resolves a bound alias to its key, and refuses an alias name never created with
    ResourceNotFoundException whose ResourceId is the account-qualified alias, creating nothing.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_GenerateMac.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")

    key_arn = _key_arn_shaped(ctx, pc.create_key(
        Exportable=False,
        KeyAttributes={
            "KeyUsage": "TR31_M7_HMAC_KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyAlgorithm": "HMAC_SHA256",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"])
    ctx.on_cleanup(_teardown(
        lambda arn=key_arn: pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3),
        "ResourceNotFoundException",
    ))

    bound = ctx.unique_name("alias/sim2real-pcd-bound-")
    pc.create_alias(AliasName=bound, KeyArn=key_arn)
    ctx.on_cleanup(_teardown(
        lambda name=bound: pc.delete_alias(AliasName=name), "ResourceNotFoundException"
    ))

    direct = data.generate_mac(
        KeyIdentifier=key_arn, MessageData=MESSAGE_HEX, GenerationAttributes=HMAC_ATTRS
    )
    via_alias = data.generate_mac(
        KeyIdentifier=bound, MessageData=MESSAGE_HEX, GenerationAttributes=HMAC_ATTRS
    )
    assert via_alias["KeyArn"] == key_arn, (
        f"GenerateMac through the bound alias reported a different key ARN "
        f"({len(via_alias['KeyArn'])} chars), expected the aliased key's ARN"
    )
    assert via_alias["Mac"] == direct["Mac"], (
        f"the alias and the key ARN produced different MACs over one message: "
        f"{via_alias['Mac']!r} vs {direct['Mac']!r}"
    )

    absent = ctx.unique_name("alias/sim2real-pcd-absent-")
    err = _refusal(lambda: data.generate_mac(
        KeyIdentifier=absent, MessageData=MESSAGE_HEX, GenerationAttributes=HMAC_ATTRS
    ))
    got = (err["Error"]["Code"], err["Error"].get("Message", ""))
    assert got == ("ResourceNotFoundException", ""), (
        f"GenerateMac through an alias never created answered {got!r}, "
        f"expected ('ResourceNotFoundException', '')"
    )
    assert err["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"the refusal carried status {err['ResponseMetadata']['HTTPStatusCode']!r}, expected 404"
    )
    expected_id = f"{ctx.account}/{absent}"
    assert err.get("ResourceId") == expected_id, (
        f"ResourceId was {err.get('ResourceId')!r}, expected the account id, a slash and the "
        f"alias name {absent!r}"
    )

    lookup = _refusal(lambda: pc.get_alias(AliasName=absent))
    assert lookup["Error"]["Code"] == "ResourceNotFoundException", (
        f"GetAlias on the refused alias name answered {lookup['Error']['Code']!r}, expected "
        f"ResourceNotFoundException: the refusal must create no alias"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
