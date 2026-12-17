"""max-sessions-per-user-evicts-the-least-recently-used-session."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "max-sessions-per-user-evicts-the-least-recently-used-session"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

CAP = 2
SID = re.compile(r"^tkn[a-z0-9]{25}$")


def _delete_quietly_if_gone(undo, *missing: str):
    """Run ``undo`` at cleanup; only the given not-found codes are swallowed."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _rejection(fn) -> tuple[str, str]:
    """``fn``'s refusal as (code, message); a call that succeeds fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it answered {res!r}")


def _session_of(jwt: str, which: str) -> str:
    """The ``sid`` claim of an access token, which must have the token-session id shape."""
    seg = jwt.split(".")[1]
    sid = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))).get("sid", "")
    assert SID.match(sid), f"the {which} access token's sid claim is {len(sid)} chars, not tkn + 25"
    return sid


def _poll_sessions(idp, pool: str, user: str, ready, what: str, ctx) -> dict:
    """Poll the admin listing (id -> row) until ``ready(rows)`` holds."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 30, 90) if left else 90)
    while True:
        rows = {r["SessionId"]: r for r in
                idp.admin_list_user_sessions(UserPoolId=pool, Username=user)["Sessions"]}
        if ready(rows):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never showed {what}; it held {len(rows)} session(s)")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """At the per-user token-session cap a new sign-in still succeeds and evicts the session used
    least recently: a refreshed older session survives and the idle one loses its refresh token.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cap-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                           "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-cap-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_session_configuration(
        UserPoolId=pool, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": CAP})
    read = idp.get_user_pool_session_configuration(UserPoolId=pool)
    assert (read["UserSessionTracking"], read["TokenSession"]["MaxPerUser"]) == ("ENABLED", CAP), (
        f"session configuration read back as {read['UserSessionTracking']!r}/{read['TokenSession']!r}")

    name = ctx.unique_name("sim2real-cap-user-")
    word = f"Cp-{uuid.uuid4().hex}5$"
    idp.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=name, Password=word, Permanent=True)

    def enter() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": word})["AuthenticationResult"]

    def refresh(tokens: dict) -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": tokens["RefreshToken"]})["AuthenticationResult"]

    oldest = enter()
    old_sid = _session_of(oldest["AccessToken"], "first sign-in")
    _poll_sessions(idp, pool, name, lambda r: old_sid in r, "the first session", ctx)
    idle = enter()
    idle_sid = _session_of(idle["AccessToken"], "second sign-in")
    assert idle_sid != old_sid, "two separate sign-ins share one session id"
    _poll_sessions(idp, pool, name, lambda r: set(r) == {old_sid, idle_sid}, "both sessions", ctx)

    # Refreshing the older session makes the second one the least recently used.
    assert _session_of(refresh(oldest)["AccessToken"], "refreshed") == old_sid, (
        "a refresh moved to a new session")
    rows = _poll_sessions(
        idp, pool, name,
        lambda r: set(r) == {old_sid, idle_sid}
        and r[old_sid]["LastActiveDate"] >= r[idle_sid]["LastActiveDate"],
        "the refreshed session active no earlier than the idle one", ctx)
    assert rows[old_sid]["CreateDate"] <= rows[idle_sid]["CreateDate"], (
        "the first sign-in's session was created after the second's")

    newest = enter()
    new_sid = _session_of(newest["AccessToken"], "sign-in at the cap")
    assert new_sid not in (old_sid, idle_sid), "the sign-in at the cap reused an existing session"

    left = _poll_sessions(idp, pool, name, lambda r: idle_sid not in r and new_sid in r,
                          "the idle session evicted and the new one listed", ctx)
    assert set(left) == {old_sid, new_sid}, (
        f"after the sign-in at the cap {len(left)} session(s) remained; idle listed="
        f"{idle_sid in left}, refreshed listed={old_sid in left}")

    evicted = _rejection(lambda: refresh(idle))
    assert evicted == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the evicted session gave {evicted!r}")
    assert _session_of(refresh(oldest)["AccessToken"], "surviving") == old_sid, (
        "the refreshed session did not survive")
    assert idp.get_user(AccessToken=newest["AccessToken"])["Username"] == name, (
        "the session created at the cap does not resolve to its user")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
