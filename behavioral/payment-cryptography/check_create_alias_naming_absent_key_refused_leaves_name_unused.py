"""create-alias-naming-absent-key-refused-leaves-name-unused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-naming-absent-key-refused-leaves-name-unused"
GROUP = "not-found"
SERVICES = ["payment-cryptography"]


def _refusal(fn) -> tuple:
    """(code, message, ResourceId) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response.get("ResourceId"))
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _drop_alias(pc, name: str):
    def undo() -> None:
        try:
            pc.delete_alias(AliasName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _listed(pc, name: str) -> list:
    """Every ListAliases entry carrying ``name``, over all pages."""
    found = []
    for page in pc.get_paginator("list_aliases").paginate():
        found.extend(a for a in page["Aliases"] if a["AliasName"] == name)
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAlias that names a key ARN of this account and Region that no key holds is refused as
    not found, creates no alias under that name, and the same name is then free for a keyless alias.
    """
    pc = ctx.client("payment-cryptography")
    name = "alias/" + ctx.unique_name("sim2real-pc-absent-")
    key_id = ctx.unique_name("sim2realnokey")
    absent_arn = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:key/{key_id}"
    # registered before the refused call, so an unexpected acceptance still deletes the alias
    ctx.on_cleanup(_drop_alias(pc, name))

    got = _refusal(lambda: pc.create_alias(AliasName=name, KeyArn=absent_arn))
    assert got == ("ResourceNotFoundException", "", absent_arn), (
        f"CreateAlias naming an absent key answered {got!r}"
    )

    read = _refusal(lambda: pc.get_alias(AliasName=name))
    assert read == ("ResourceNotFoundException", "", name), (
        f"GetAlias of the name the refused CreateAlias carried answered {read!r}"
    )
    assert _listed(pc, name) == [], "ListAliases holds the name the refused CreateAlias carried"

    # the identical name without the absent key is accepted, so the refusal was the key
    made = pc.create_alias(AliasName=name)["Alias"]
    assert (made["AliasName"], made.get("KeyArn")) == (name, None), (
        f"a keyless CreateAlias echoed {made!r}"
    )
    fetched = pc.get_alias(AliasName=name)["Alias"]
    assert (fetched["AliasName"], fetched.get("KeyArn")) == (name, None), (
        f"GetAlias of the keyless alias read {fetched!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
