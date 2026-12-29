"""rotated-out-refresh-token-of-a-tracked-session-rejected."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rotated-out-refresh-token-of-a-tracked-session-rejected"
GROUP = "session-management"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered with keys {sorted(out)!r}")


def _sid(token: str) -> str:
    """The ``sid`` claim of a JWT's payload."""
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["sid"]


def _await_sessions(idp, pool_id: str, user: str, expected: set, ctx) -> None:
    """Poll AdminListUserSessions until the user's token sessions are exactly ``expected``."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(10.0, min(90.0, left - 40.0))
    deadline = time.monotonic() + cap
    while True:
        rows = idp.admin_list_user_sessions(UserPoolId=pool_id, Username=user)["Sessions"]
        seen = {r["SessionId"] for r in rows if r["SessionType"] == "TOKEN"}
        if seen == expected:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {cap:.0f}s the user holds {len(seen)} token session(s), "
                f"{len(seen & expected)} of the {len(expected)} expected, "
                f"{len(seen - expected)} unexpected"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Under session tracking, rotating a refresh token with no grace period keeps one session and
    its sid, and the rotated-out token is refused while its successor still rotates.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rotation-session-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20}
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="rotation-session-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH"],
        RefreshTokenRotation={"Feature": "ENABLED", "RetryGracePeriodSeconds": 0},
    )["UserPoolClient"]["ClientId"]
    user, secret = "mary-major", "Vk2@" + secrets.token_hex(12)
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                Permanent=True)

    def rotate(token: str) -> dict:
        return idp.get_tokens_from_refresh_token(RefreshToken=token, ClientId=app)[
            "AuthenticationResult"]

    issued = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]
    session = _sid(issued["AccessToken"])
    _await_sessions(idp, pool_id, user, {session}, ctx)

    second = rotate(issued["RefreshToken"])
    assert second["RefreshToken"] != issued["RefreshToken"], "rotation returned the same token"
    assert _sid(second["AccessToken"]) == session, "rotation moved the tokens to another sid"
    _await_sessions(idp, pool_id, user, {session}, ctx)

    got = _refusal(lambda: rotate(issued["RefreshToken"]))
    assert got == ("RefreshTokenReuseException", "Refresh token reuse detected"), (
        f"rotating the rotated-out refresh token gave {got!r}"
    )

    # The successor is unaffected: it rotates again under the same session.
    third = rotate(second["RefreshToken"])
    assert third["RefreshToken"] not in (issued["RefreshToken"], second["RefreshToken"]), (
        "the second rotation returned an earlier refresh token"
    )
    assert _sid(third["AccessToken"]) == session, "the second rotation moved to another sid"
    profile = idp.get_user(AccessToken=third["AccessToken"])["Username"]
    assert profile == user, f"GetUser with the newest access token names {profile!r}"
    _await_sessions(idp, pool_id, user, {session}, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
