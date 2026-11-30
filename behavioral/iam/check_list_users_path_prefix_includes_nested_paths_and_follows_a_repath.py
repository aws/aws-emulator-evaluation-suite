"""list-users-path-prefix-includes-nested-paths-and-follows-a-repath."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-users-path-prefix-includes-nested-paths-and-follows-a-repath"
GROUP = "identity-inventory"
SERVICES = ["iam"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListUsers PathPrefix matches the whole subtree, nested paths included, and UpdateUser NewPath
    moves a user out of every old-prefix listing into the new one, so path-scoped inventories stay exact.
    """
    iam = ctx.client("iam")
    base = "/" + ctx.unique_name("sim2real-lupath-") + "/"
    nested = base + "team/"
    elsewhere = "/" + ctx.unique_name("sim2real-lupath-moved-") + "/"
    top = _user(ctx, iam, base)
    deep = _user(ctx, iam, nested)

    assert _names(iam, base) == {top, deep}, (
        f"PathPrefix {base!r} must list the user at it and the one nested under it; got "
        f"{sorted(_names(iam, base))!r}"
    )
    assert _names(iam, nested) == {deep}, (
        f"PathPrefix {nested!r} must list only the nested user; got {sorted(_names(iam, nested))!r}"
    )

    iam.update_user(UserName=deep, NewPath=elsewhere)
    moved = _poll(lambda: _names(iam, elsewhere), lambda s: s == {deep},
                  description=f"the repathed user listing under {elsewhere!r}")
    assert moved == {deep}, f"only the repathed user may list under {elsewhere!r}; got {sorted(moved)!r}"
    assert _names(iam, nested) == set(), (
        f"the repathed user must leave {nested!r}; got {sorted(_names(iam, nested))!r}"
    )
    assert _names(iam, base) == {top}, (
        f"after the repath {base!r} must list only the user that stayed; got {sorted(_names(iam, base))!r}"
    )
    path = iam.get_user(UserName=deep)["User"]["Path"]
    assert path == elsewhere, f"GetUser must report the new path {elsewhere!r}; got {path!r}"


def _names(iam, prefix: str) -> set[str]:
    """Every user name ListUsers(PathPrefix=prefix) reports, across all pages."""
    out: set[str] = set()
    for page in iam.get_paginator("list_users").paginate(PathPrefix=prefix):
        out |= {u["UserName"] for u in page["Users"]}
    return out


def _poll(probe, predicate, *, timeout_s: float = 60.0, interval_s: float = 2.0, description: str):
    """Bounded poll for IAM propagation; RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _user(ctx, iam, path: str) -> str:
    """A tagged user under path, deleted at cleanup."""
    name = ctx.unique_name("sim2real-lupath-u-")
    iam.create_user(UserName=name, Path=path, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
