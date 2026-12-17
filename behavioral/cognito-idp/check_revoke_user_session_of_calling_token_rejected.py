"""revoke-user-session-of-calling-token-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-user-session-of-calling-token-rejected"
GROUP = "sessions"
SERVICES = ["cognito-idp"]

_SESSION_ID = re.compile(r"^tkn[a-z0-9]{25}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _own_sessions(idp, access_token: str) -> set:
    ids, token = set(), None
    while True:
        page = idp.list_user_sessions(
            AccessToken=access_token, **({"NextToken": token} if token else {}))
        ids.update(s["SessionId"] for s in page.get("Sessions", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _await_listing(idp, access_token: str, want: set, budget_s: float = 60.0) -> set:
    """Poll ListUserSessions until it equals ``want``; the list is eventually consistent."""
    give_up = time.monotonic() + budget_s
    while True:
        seen = _own_sessions(idp, access_token)
        if seen == want or time.monotonic() > give_up:
            return seen
        time.sleep(2)


def _await_one_more(idp, access_token: str, known: set, budget_s: float = 60.0) -> str:
    """Poll until exactly one session id beyond ``known`` is listed and return it."""
    give_up = time.monotonic() + budget_s
    while True:
        fresh = _own_sessions(idp, access_token) - known
        if len(fresh) == 1:
            new_id = fresh.pop()
            assert _SESSION_ID.match(new_id), f"a token session id was {new_id!r}"
            return new_id
        if time.monotonic() > give_up:
            raise AssertionError(f"after a sign-in, {len(fresh)} new session ids were listed")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RevokeUserSession refuses the session its own access token belongs to, which stays usable,
    while the same token revokes the user's other session, whose access and refresh tokens then fail."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-rvk-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-rvk-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 5})

    user = ctx.unique_name("sim2real-behav-rvk-user-")
    secret = f"Aa1!{secrets.token_hex(10)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret})["AuthenticationResult"]

    mine = sign_in()
    mine_id = _await_one_more(idp, mine["AccessToken"], set())
    other = sign_in()
    other_id = _await_one_more(idp, mine["AccessToken"], {mine_id})

    own = _refusal(lambda: idp.revoke_user_session(
        AccessToken=mine["AccessToken"], SessionId=mine_id))
    assert own == (
        "ForbiddenException", "The current session cannot be revoked with RevokeUserSession."), (
        f"revoking the calling token's own session gave {own!r}"
    )
    still = _await_listing(idp, mine["AccessToken"], {mine_id, other_id})
    assert still == {mine_id, other_id}, (
        f"after the refused revoke the own session is listed: {mine_id in still}, "
        f"the other: {other_id in still}"
    )
    me = idp.get_user(AccessToken=mine["AccessToken"])
    assert me["Username"] == user, "the calling token no longer reads its own user"

    idp.revoke_user_session(AccessToken=mine["AccessToken"], SessionId=other_id)
    left = _await_listing(idp, mine["AccessToken"], {mine_id})
    assert left == {mine_id}, (
        f"after revoking the other session the list holds the own session: {mine_id in left}, "
        f"the revoked one: {other_id in left}"
    )
    dead_access = _refusal(lambda: idp.get_user(AccessToken=other["AccessToken"]))
    assert dead_access == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"GetUser with the revoked session's access token gave {dead_access!r}"
    )
    dead_refresh = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": other["RefreshToken"]}))
    assert dead_refresh == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the revoked session gave {dead_refresh!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
