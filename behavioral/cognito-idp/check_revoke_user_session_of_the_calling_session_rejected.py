"""revoke-user-session-of-the-calling-session-rejected."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-user-session-of-the-calling-session-rejected"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

TOKEN_SESSION = re.compile(r"^tkn[a-z0-9]{25}$")


def _deleting(undo, *absent: str):
    """Cleanup wrapper: the listed codes mean already gone, anything else propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; raises if ``fn`` succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _sid(jwt: str) -> str:
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("sid", "")


def _current_flags(idp, access_token: str, want: set, ctx) -> dict:
    """Poll the caller's own listing until it holds exactly ``want``; map id -> IsCurrentSession."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 30, 90) if left else 90)
    while True:
        rows = idp.list_user_sessions(AccessToken=access_token)["Sessions"]
        flags = {r["SessionId"]: r["IsCurrentSession"] for r in rows}
        if set(flags) == want:
            return flags
        if time.monotonic() > deadline:
            raise AssertionError(f"own listing held {len(flags)} session(s), expected {len(want)}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A signed-in user cannot revoke the session its own access token belongs to: the call is
    refused and that session keeps working, while revoking its other session succeeds.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-own-sess-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_deleting(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-own-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_session_configuration(
        UserPoolId=pool, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20})

    login = ctx.unique_name("sim2real-own-user-")
    phrase = f"Ow-{uuid.uuid4().hex}7#"
    idp.admin_create_user(UserPoolId=pool, Username=login, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=login, Password=phrase, Permanent=True)

    def authenticate() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": login, "PASSWORD": phrase})["AuthenticationResult"]

    laptop, phone = authenticate(), authenticate()
    mine, other = _sid(laptop["AccessToken"]), _sid(phone["AccessToken"])
    assert TOKEN_SESSION.match(mine) and TOKEN_SESSION.match(other) and mine != other, (
        f"sid claims were {len(mine)} and {len(other)} chars, distinct={mine != other}")

    flags = _current_flags(idp, laptop["AccessToken"], {mine, other}, ctx)
    assert flags == {mine: True, other: False}, (
        f"IsCurrentSession flags for (calling, other) were {(flags[mine], flags[other])!r}")

    got = _refused(lambda: idp.revoke_user_session(AccessToken=laptop["AccessToken"], SessionId=mine))
    assert got == ("ForbiddenException", "The current session cannot be revoked with RevokeUserSession."), (
        f"revoking the calling session gave {got!r}")

    still = idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": laptop["RefreshToken"]})["AuthenticationResult"]
    assert _sid(still["AccessToken"]) == mine, "the refused revoke left the calling session unusable"
    assert idp.get_user(AccessToken=laptop["AccessToken"])["Username"] == login, (
        "the calling access token stopped resolving after a refused revoke")

    idp.revoke_user_session(AccessToken=laptop["AccessToken"], SessionId=other)
    after = _refused(lambda: idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": phone["RefreshToken"]}))
    assert after == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the session revoked by its sibling gave {after!r}")
    flags = _current_flags(idp, laptop["AccessToken"], {mine}, ctx)
    assert flags == {mine: True}, (
        f"after revoking the other session the calling one listed as current={flags[mine]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
