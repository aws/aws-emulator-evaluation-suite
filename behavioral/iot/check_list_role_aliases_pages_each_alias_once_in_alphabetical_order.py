"""list-role-aliases-pages-each-alias-once-in-alphabetical-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-role-aliases-pages-each-alias-once-in-alphabetical-order"
GROUP = "pagination"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "credentials.iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(iot, ascending: bool | None, own: set[str]) -> tuple[list[str], int]:
    """Own aliases in one-item-per-page walk order, and the page count; None omits ascendingOrder."""
    seen: list[str] = []
    pages = 0
    kwargs: dict = {"pageSize": 1}
    if ascending is not None:
        kwargs["ascendingOrder"] = ascending
    while True:
        page = iot.list_role_aliases(**kwargs)
        pages += 1
        aliases = page["roleAliases"]
        assert len(aliases) <= 1, f"pageSize=1 returned {len(aliases)} aliases on one page"
        seen.extend(a for a in aliases if a in own)
        marker = page.get("nextMarker")
        if not marker:
            return seen, pages
        assert pages < 500, f"the walk had not ended after {pages} pages"
        kwargs["marker"] = marker


def _converged(iot, own: set[str], ascending: bool | None, budget_s: float = 60.0) -> list[str]:
    """Walk until every own alias is listed; a new alias may show up in listings late."""
    deadline = time.monotonic() + budget_s
    while True:
        seen, _ = _walk(iot, ascending, own)
        if set(seen) == own or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRoleAliases walked one alias per page returns each alias exactly once, ascending
    alphabetical with ascendingOrder and the reverse without it, so markers neither skip nor repeat.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-ralist-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    stem = ctx.unique_name("sim2real-ralist-")
    names = [f"{stem}-{suffix}" for suffix in ("c", "a", "b")]
    for alias in names:
        iot.create_role_alias(
            roleAlias=alias, roleArn=role_arn, tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(
            _teardown(lambda a=alias: iot.delete_role_alias(roleAlias=a), "ResourceNotFoundException")
        )
    own = set(names)

    ascending = _converged(iot, own, True)
    assert ascending == sorted(own), (
        f"ascending walk returned {ascending!r}, expected each alias once as {sorted(own)!r}"
    )

    descending = _converged(iot, own, False)
    assert descending == sorted(own, reverse=True), (
        f"ascendingOrder=False walk returned {descending!r}, expected {sorted(own, reverse=True)!r}"
    )

    default = _converged(iot, own, None)
    assert default == sorted(own, reverse=True), (
        f"walk without ascendingOrder returned {default!r}, expected {sorted(own, reverse=True)!r}"
    )

    seen, pages = _walk(iot, True, own)
    assert pages >= len(own), f"pageSize=1 walk over {len(own)} own aliases took {pages} pages"
    assert seen == sorted(own), f"a second ascending walk returned {seen!r}"

    iot.delete_role_alias(roleAlias=names[1])
    remaining = own - {names[1]}
    deadline = time.monotonic() + 60
    while True:
        after, _ = _walk(iot, True, own)
        if after == sorted(remaining) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert after == sorted(remaining), (
        f"after deleting one alias the walk returned {after!r}, expected {sorted(remaining)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
