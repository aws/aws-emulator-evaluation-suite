"""list-aliases-small-pages-show-each-alias-once-and-drop-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-aliases-small-pages-show-each-alias-once-and-drop-deleted"
GROUP = "alias"
SERVICES = ["payment-cryptography"]


def _cleanup_alias(pc, name: str):
    """Delete alias ``name``; a missing alias is the only answer treated as done."""

    def undo() -> None:
        try:
            pc.delete_alias(AliasName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _not_found(call) -> tuple:
    """(code, message, ResourceId) of the refusal ``call`` raises; a success fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response.get("ResourceId"))
    raise AssertionError(f"the call on a deleted alias succeeded with {reply!r}")


def _own_entries(pc, prefix: str) -> list:
    """Names under ``prefix`` from every ListAliases page of two, followed token by token."""
    names, token = [], None
    while True:
        kwargs = {"MaxResults": 2}
        if token:
            kwargs["NextToken"] = token
        page = pc.list_aliases(**kwargs)
        assert len(page["Aliases"]) <= 2, f"a MaxResults=2 page held {len(page['Aliases'])} aliases"
        names.extend(a["AliasName"] for a in page["Aliases"] if a["AliasName"].startswith(prefix))
        token = page.get("NextToken")
        if not token:
            return names


def _settle(ctx, pc, prefix: str, want: list) -> list:
    """Re-read the listing until it equals ``want`` or the bounded poll ends; return the last read."""
    seen = sorted(_own_entries(pc, prefix))
    for _ in range(15):
        left = ctx.time_left()
        if seen == want or (left is not None and left < 30):
            break
        time.sleep(2)
        seen = sorted(_own_entries(pc, prefix))
    return seen


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListAliases paged two at a time lists each of three aliases exactly once; after one is
    deleted the pages omit it, reads and updates of it are not found, and its name is reusable.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_ListAliases.html
    """
    pc = ctx.client("payment-cryptography")
    prefix = "alias/" + ctx.unique_name("sim2real-pcls") + "-"
    names = [f"{prefix}{label}" for label in ("amber", "birch", "cedar")]
    for name in names:
        ctx.on_cleanup(_cleanup_alias(pc, name))
        made = pc.create_alias(AliasName=name)["Alias"]
        assert made == {"AliasName": name}, f"CreateAlias with no key answered {made!r}"

    listed = _settle(ctx, pc, prefix, sorted(names))
    assert listed == sorted(names), (
        f"two-per-page ListAliases yielded {listed!r} under the prefix, expected each of "
        f"{sorted(names)!r} once"
    )

    gone = names[1]
    pc.delete_alias(AliasName=gone)
    remaining = sorted(n for n in names if n != gone)
    after = _settle(ctx, pc, prefix, remaining)
    assert after == remaining, (
        f"after deleting one alias the pages yielded {after!r}, expected {remaining!r}"
    )

    read = _not_found(lambda: pc.get_alias(AliasName=gone))
    assert read == ("ResourceNotFoundException", "", gone), (
        f"GetAlias of the deleted alias answered {read!r}"
    )
    update = _not_found(lambda: pc.update_alias(AliasName=gone))
    assert update == ("ResourceNotFoundException", "", gone), (
        f"UpdateAlias of the deleted alias answered {update!r}"
    )

    again = pc.create_alias(AliasName=gone)["Alias"]
    assert again == {"AliasName": gone}, f"re-creating the deleted alias name answered {again!r}"
    restored = _settle(ctx, pc, prefix, sorted(names))
    assert restored == sorted(names), (
        f"after re-creating the name the pages yielded {restored!r}, expected {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
