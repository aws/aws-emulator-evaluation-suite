"""update-alias-to-absent-key-refused-alias-stays-keyless."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-alias-to-absent-key-refused-alias-stays-keyless"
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


def _listing_of(ctx, pc, name: str) -> list:
    """The ListAliases entries for ``name``, polled until the new alias appears."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        found = []
        for page in pc.get_paginator("list_aliases").paginate():
            found.extend(a for a in page["Aliases"] if a["AliasName"] == name)
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAlias that points a keyless alias at a key ARN no key holds is refused as not found and
    the alias keeps no key in GetAlias and ListAliases; an UpdateAlias without a KeyArn succeeds.
    """
    pc = ctx.client("payment-cryptography")
    name = "alias/" + ctx.unique_name("sim2real-pc-rebind-")
    key_id = ctx.unique_name("sim2realnokey")
    absent_arn = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:key/{key_id}"

    pc.create_alias(AliasName=name)
    ctx.on_cleanup(_drop_alias(pc, name))

    # positive control: the legal neighbour, an update that names no key, is accepted
    kept = pc.update_alias(AliasName=name)["Alias"]
    assert (kept["AliasName"], kept.get("KeyArn")) == (name, None), (
        f"UpdateAlias with no KeyArn echoed {kept!r}"
    )

    got = _refusal(lambda: pc.update_alias(AliasName=name, KeyArn=absent_arn))
    assert got == ("ResourceNotFoundException", "", absent_arn), (
        f"UpdateAlias to an absent key answered {got!r}"
    )

    fetched = pc.get_alias(AliasName=name)["Alias"]
    assert (fetched["AliasName"], fetched.get("KeyArn")) == (name, None), (
        f"after the refused UpdateAlias, GetAlias read {fetched!r}"
    )
    listed = _listing_of(ctx, pc, name)
    assert [(a["AliasName"], a.get("KeyArn")) for a in listed] == [(name, None)], (
        f"after the refused UpdateAlias, ListAliases held {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
