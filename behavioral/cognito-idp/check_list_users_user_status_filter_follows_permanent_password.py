"""list-users-user-status-filter-follows-permanent-password."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-users-user-status-filter-follows-permanent-password'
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


def _usernames(idp, pool_id: str, expr: str) -> set[str]:
    """The usernames a server-side ListUsers filter selects, across every page."""
    found: set[str] = set()
    request = {"UserPoolId": pool_id, "Filter": expr}
    while True:
        page = idp.list_users(**request)
        found |= {u["Username"] for u in page["Users"]}
        if not page.get("PaginationToken"):
            return found
        request["PaginationToken"] = page["PaginationToken"]


def _settles(idp, pool_id: str, expr: str, want: set[str]) -> None:
    """Re-read the filter until its result is ``want``, failing with the last result after 60 s."""
    stop = time.monotonic() + 60
    got = _usernames(idp, pool_id, expr)
    while got != want:
        if time.monotonic() > stop:
            raise AssertionError(f"{expr!r} selected {sorted(got)!r}; expected {sorted(want)!r}")
        time.sleep(2)
        got = _usernames(idp, pool_id, expr)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """`cognito:user_status` selects users by account status, case-insensitively, and moves a user
    from FORCE_CHANGE_PASSWORD to CONFIRMED once a permanent password lets them sign in unchallenged.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ListUsers.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-usflt-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-usflt-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    secret = "Pw1!" + ctx.unique_name("Sx")
    waiting = ctx.unique_name("sim2real-wait-")
    settled = ctx.unique_name("sim2real-done-")
    for name in (waiting, settled):
        idp.admin_create_user(
            UserPoolId=pool_id, Username=name, TemporaryPassword=secret, MessageAction="SUPPRESS"
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
            "UserNotFoundException", "ResourceNotFoundException",
        ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=settled, Password=secret, Permanent=True)

    _settles(idp, pool_id, 'cognito:user_status = "FORCE_CHANGE_PASSWORD"', {waiting})
    _settles(idp, pool_id, 'cognito:user_status = "CONFIRMED"', {settled})
    _settles(idp, pool_id, 'cognito:user_status = "confirmed"', {settled})

    first = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": waiting, "PASSWORD": secret},
    )
    assert first.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a FORCE_CHANGE_PASSWORD user signed in with ChallengeName={first.get('ChallengeName')!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=waiting, Password=secret, Permanent=True)
    _settles(idp, pool_id, 'cognito:user_status = "CONFIRMED"', {waiting, settled})
    _settles(idp, pool_id, 'cognito:user_status = "FORCE_CHANGE_PASSWORD"', set())

    second = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": waiting, "PASSWORD": secret},
    )
    assert "ChallengeName" not in second, (
        f"a CONFIRMED user was still challenged with {second.get('ChallengeName')!r}"
    )
    issued = second.get("AuthenticationResult", {})
    assert issued.get("TokenType") == "Bearer" and issued.get("AccessToken"), (
        f"sign-in after the permanent password returned {sorted(issued)!r}, expected Bearer tokens"
    )
    who = idp.get_user(AccessToken=issued["AccessToken"])["Username"]
    assert who == waiting, f"the issued access token resolved to {who!r}, expected {waiting!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
