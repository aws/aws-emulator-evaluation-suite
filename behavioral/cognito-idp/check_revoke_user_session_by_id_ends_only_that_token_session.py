"""revoke-user-session-by-id-ends-only-that-token-session."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-user-session-by-id-ends-only-that-token-session"
GROUP = "session-management"
SERVICES = ["cognito-idp"]

_SESSION_ID = re.compile(r"^tkn[a-z0-9]{25}$")
_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _claims(jwt: str) -> dict:
    """The decoded payload of a JWT, without verifying it."""
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def _token_ids(sessions: list) -> set:
    return {s["SessionId"] for s in sessions if s.get("SessionType") == "TOKEN"}


def _poll(read, done, what: str, ctx, budget_s: float = 60.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    left = ctx.time_left()
    budget = min(budget_s, left - 20) if left is not None else budget_s
    deadline = time.monotonic() + max(budget, 5.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """With session tracking on, each sign-in is its own token session named by the sid claim;
    revoking one by id ends its refresh and access tokens while the caller's session keeps working.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-sess-")
    pool = idp.create_user_pool(
        PoolName=pool_name,
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert _POOL_ID.match(pool_id), f"user pool id has an unexpected shape: {pool_id!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-sess-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]+", client_id), f"client id has an unexpected shape: {client_id!r}"

    set_resp = idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20}
    )
    assert set_resp.get("UserSessionTracking") == "ENABLED", f"set answered {set_resp!r}"
    read_back = idp.get_user_pool_session_configuration(UserPoolId=pool_id)
    assert read_back.get("UserSessionTracking") == "ENABLED", (
        f"session tracking reads back as {read_back.get('UserSessionTracking')!r}"
    )
    assert read_back.get("TokenSession", {}).get("MaxPerUser") == 20, (
        f"MaxPerUser reads back as {read_back.get('TokenSession')!r}"
    )

    username = ctx.unique_name("sim2real-user-")
    password = f"Aa1!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    def sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]

    first = sign_in()
    second = sign_in()
    sid_first = _claims(first["AccessToken"]).get("sid")
    sid_second = _claims(second["AccessToken"]).get("sid")
    assert isinstance(sid_first, str) and _SESSION_ID.match(sid_first), (
        f"first access token's sid claim has an unexpected shape: {sid_first!r}"
    )
    assert isinstance(sid_second, str) and _SESSION_ID.match(sid_second), (
        f"second access token's sid claim has an unexpected shape: {sid_second!r}"
    )
    assert sid_first != sid_second, "two separate sign-ins carried the same sid claim"
    assert _claims(first["IdToken"]).get("sid") == sid_first, (
        "the ID token's sid claim differs from its access token's"
    )

    listed = _poll(
        lambda: idp.list_user_sessions(AccessToken=first["AccessToken"])["Sessions"],
        lambda s: _token_ids(s) == {sid_first, sid_second},
        "ListUserSessions listing exactly both token sessions",
        ctx,
    )
    by_id = {s["SessionId"]: s for s in listed}
    assert by_id[sid_first].get("IsCurrentSession") is True, (
        f"the caller's own session is not marked current: {by_id[sid_first]!r}"
    )
    assert by_id[sid_second].get("IsCurrentSession") is False, (
        f"the other session is marked current: {by_id[sid_second]!r}"
    )
    for sid in (sid_first, sid_second):
        assert by_id[sid].get("ClientId") == client_id, (
            f"session {sid!r} names an unexpected app client"
        )

    before = idp.get_user(AccessToken=second["AccessToken"])
    assert before["Username"] == username, (
        f"GetUser on the second session before its revocation named {before['Username']!r}"
    )
    renewed = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": second["RefreshToken"]},
    )["AuthenticationResult"]
    assert _claims(renewed["AccessToken"]).get("sid") == sid_second, (
        "a refresh of the second session before its revocation issued a different sid claim"
    )

    idp.revoke_user_session(
        AccessToken=first["AccessToken"], SessionId=sid_second, RevokeAssociatedSessions="NONE"
    )

    remaining = _poll(
        lambda: idp.admin_list_user_sessions(UserPoolId=pool_id, Username=username)["Sessions"],
        lambda s: _token_ids(s) == {sid_first},
        "AdminListUserSessions listing only the unrevoked session",
        ctx,
    )
    assert all(s.get("IsCurrentSession") is False for s in remaining), (
        f"AdminListUserSessions marked a session current: {remaining!r}"
    )

    got = _refusal(
        lambda: idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": second["RefreshToken"]},
        )
    )
    assert got == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the revoked session answered {got!r}"
    )
    got = _refusal(lambda: idp.get_user(AccessToken=second["AccessToken"]))
    assert got == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"the revoked session's access token answered {got!r}"
    )

    me = idp.get_user(AccessToken=first["AccessToken"])
    assert me["Username"] == username, f"GetUser on the kept session named {me['Username']!r}"
    refreshed = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    )["AuthenticationResult"]
    assert _claims(refreshed["AccessToken"]).get("sid") == sid_first, (
        "a refresh of the kept session issued an access token with a different sid claim"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
