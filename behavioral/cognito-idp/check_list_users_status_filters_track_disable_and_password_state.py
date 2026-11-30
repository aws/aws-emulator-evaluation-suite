"""list-users-status-filters-track-disable-and-password-state."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-users-status-filters-track-disable-and-password-state"
GROUP = "user-search"
SERVICES = ["cognito-idp"]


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


def _matching(idp, pool_id: str, expr: str) -> set[str]:
    names: set[str] = set()
    for page in idp.get_paginator("list_users").paginate(UserPoolId=pool_id, Filter=expr):
        names.update(u["Username"] for u in page["Users"])
    return names


def _converges(idp, pool_id: str, expr: str, want: set[str], budget_s: float = 60.0) -> None:
    """Poll ListUsers under ``expr`` until it names exactly ``want``; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    seen = _matching(idp, pool_id, expr)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListUsers {expr!r} names {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)
        seen = _matching(idp, pool_id, expr)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListUsers filters on cognito:user_status (case-insensitive value) and on status (Enabled or
    Disabled, case-sensitive) return exactly the users in that state, following each change.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-status-flt-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    active, pending, blocked = "martha.rivera", "john.doe", "jane.doe"
    for name in (active, pending, blocked):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(_teardown(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
            "UserNotFoundException", "ResourceNotFoundException",
        ))
    for name in (active, blocked):
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name,
                                    Password="Pw1!" + secrets.token_urlsafe(12), Permanent=True)
    idp.admin_disable_user(UserPoolId=pool_id, Username=blocked)

    _converges(idp, pool_id, 'cognito:user_status = "FORCE_CHANGE_PASSWORD"', {pending})
    _converges(idp, pool_id, 'cognito:user_status = "force_change_password"', {pending})
    _converges(idp, pool_id, 'cognito:user_status = "CONFIRMED"', {active, blocked})
    _converges(idp, pool_id, 'status = "Disabled"', {blocked})
    _converges(idp, pool_id, 'status = "Enabled"', {active, pending})
    lowered = _matching(idp, pool_id, 'status = "disabled"')
    assert lowered == set(), f'status = "disabled" matched {sorted(lowered)!r}; the value is case-sensitive'

    idp.admin_set_user_password(UserPoolId=pool_id, Username=pending,
                                Password="Pw1!" + secrets.token_urlsafe(12), Permanent=True)
    idp.admin_enable_user(UserPoolId=pool_id, Username=blocked)

    _converges(idp, pool_id, 'cognito:user_status = "FORCE_CHANGE_PASSWORD"', set())
    _converges(idp, pool_id, 'cognito:user_status = "CONFIRMED"', {active, pending, blocked})
    _converges(idp, pool_id, 'status = "Disabled"', set())
    _converges(idp, pool_id, 'status = "Enabled"', {active, pending, blocked})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
