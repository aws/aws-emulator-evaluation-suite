"""list-user-sessions-while-tracking-is-disabled-rejected."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-sessions-while-tracking-is-disabled-rejected"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

SID = re.compile(r"^tkn[a-z0-9]{25}$")


def _cleanup_tolerating(undo, *not_there: str):
    """Teardown that ignores only ``not_there`` codes and raises on every other failure."""

    def fire() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_there:
                raise

    return fire


def _deny(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; returning normally is a failure."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected but the call returned {reply!r}")


def _payload(jwt: str) -> dict:
    chunk = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(chunk + "=" * (-len(chunk) % 4)))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a pool that never enabled session tracking, tokens carry no sid and listing sessions is
    refused; once tracking is enabled the next sign-in carries a sid and the same listing returns it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-notrack-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_cleanup_tolerating(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                       "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-notrack-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    default = idp.get_user_pool_session_configuration(UserPoolId=pool)
    assert (default["UserSessionTracking"], default["TokenSession"]["MaxPerUser"]) == ("DISABLED", 20), (
        f"a new pool's session configuration was {default['UserSessionTracking']!r}/{default['TokenSession']!r}")

    who = ctx.unique_name("sim2real-notrack-user-")
    key = f"Nt-{uuid.uuid4().hex}3%"
    idp.admin_create_user(UserPoolId=pool, Username=who, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=who, Password=key, Permanent=True)

    def login() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": who, "PASSWORD": key})["AuthenticationResult"]

    untracked = login()
    assert "sid" not in _payload(untracked["AccessToken"]), "an untracked pool's access token carries sid"
    assert idp.get_user(AccessToken=untracked["AccessToken"])["Username"] == who, (
        "the untracked sign-in's access token does not resolve to its user")

    own = _deny(lambda: idp.list_user_sessions(AccessToken=untracked["AccessToken"]))
    assert own == ("OperationNotEnabledException", "Session Tracking is not enabled for this pool"), (
        f"listing own sessions with tracking disabled gave {own!r}")
    admin = _deny(lambda: idp.admin_list_user_sessions(UserPoolId=pool, Username=who))
    assert admin == ("OperationNotEnabledException", "Session Tracking is not enabled for this pool"), (
        f"listing a user's sessions with tracking disabled gave {admin!r}")

    idp.set_user_pool_session_configuration(
        UserPoolId=pool, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20})
    tracked = login()
    sid = _payload(tracked["AccessToken"]).get("sid", "")
    assert SID.match(sid), f"after enabling tracking the sid claim is {len(sid)} chars, not tkn + 25"

    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 30, 90) if left else 90)
    while True:
        rows = idp.list_user_sessions(AccessToken=tracked["AccessToken"])["Sessions"]
        if any(r["SessionId"] == sid for r in rows):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the tracked sign-in never listed; {len(rows)} row(s) seen")
        time.sleep(2)
    mine = [r for r in rows if r["SessionId"] == sid][0]
    assert (mine["SessionType"], mine["IsCurrentSession"]) == ("TOKEN", True), (
        f"the tracked session listed as {(mine['SessionType'], mine['IsCurrentSession'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
