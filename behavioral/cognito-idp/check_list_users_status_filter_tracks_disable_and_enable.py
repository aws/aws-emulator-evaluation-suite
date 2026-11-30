"""list-users-status-filter-tracks-disable-and-enable."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-users-status-filter-tracks-disable-and-enable'
GROUP = 'list-users-filter'
SERVICES = ['cognito-idp']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _matching(idp, pool_id: str, expr: str) -> set[str]:
    """Every username ListUsers returns for ``expr``, following PaginationToken to the end."""
    names: set[str] = set()
    kwargs = {"UserPoolId": pool_id, "Filter": expr}
    while True:
        page = idp.list_users(**kwargs)
        names.update(u["Username"] for u in page["Users"])
        token = page.get("PaginationToken")
        if not token:
            return names
        kwargs["PaginationToken"] = token


def _converges(idp, pool_id: str, expr: str, want: set[str]) -> set[str]:
    """Poll the filter until it returns exactly ``want``; raise quoting the last answer."""
    deadline = time.monotonic() + 60
    while True:
        got = _matching(idp, pool_id, expr)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"filter {expr!r} kept returning {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListUsers `status` operand selects users by their enabled flag, matches its value
    case-sensitively, and follows a user through AdminDisableUser and AdminEnableUser.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ListUsers.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-stflt-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    keeper = ctx.unique_name("sim2real-keep-")
    toggled = ctx.unique_name("sim2real-flip-")
    for name in (keeper, toggled):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(_teardown(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
            "UserNotFoundException", "ResourceNotFoundException",
        ))

    _converges(idp, pool_id, 'status = "Enabled"', {keeper, toggled})
    early = _matching(idp, pool_id, 'status = "Disabled"')
    assert early == set(), f"before any disable, status = Disabled matched {sorted(early)!r}"

    idp.admin_disable_user(UserPoolId=pool_id, Username=toggled)
    flag = idp.admin_get_user(UserPoolId=pool_id, Username=toggled)["Enabled"]
    assert flag is False, f"AdminGetUser reports Enabled={flag!r} after AdminDisableUser"
    _converges(idp, pool_id, 'status = "Disabled"', {toggled})
    _converges(idp, pool_id, 'status = "Enabled"', {keeper})

    lowered = _matching(idp, pool_id, 'status = "disabled"')
    assert lowered == set(), (
        f"the case-sensitive status operand matched {sorted(lowered)!r} for the value 'disabled'"
    )

    idp.admin_enable_user(UserPoolId=pool_id, Username=toggled)
    _converges(idp, pool_id, 'status = "Disabled"', set())
    _converges(idp, pool_id, 'status = "Enabled"', {keeper, toggled})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
