"""list-user-sessions-rejected-until-session-tracking-is-enabled."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-sessions-rejected-until-session-tracking-is-enabled"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Willow-Copper-58!north"
UNTRACKED = ("OperationNotEnabledException", "Session Tracking is not enabled for this pool")


def _token_claims(token: str) -> dict:
    """A JWT's payload as a dict; the signature is not checked."""
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _rejection(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _pool_teardown(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With session tracking off, tokens carry no sid and both session listings are refused;
    once tracking is enabled a new sign-in carries a sid that ListUserSessions returns as current.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-untracked-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _pool_teardown(idp, pid))

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-untracked-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    default = idp.get_user_pool_session_configuration(UserPoolId=pool_id)
    assert default.get("UserSessionTracking") == "DISABLED", (
        f"a new pool reports session tracking {default.get('UserSessionTracking')!r}"
    )

    user = ctx.unique_name("untracked-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=PASSPHRASE,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": PASSPHRASE},
        )["AuthenticationResult"]

    before = sign_in()
    assert "sid" not in _token_claims(before["AccessToken"]), (
        "an access token issued without session tracking carries a sid claim"
    )
    assert idp.get_user(AccessToken=before["AccessToken"])["Username"] == user, (
        "the untracked sign-in's access token is not usable"
    )

    own = _rejection(lambda: idp.list_user_sessions(AccessToken=before["AccessToken"]))
    assert own == UNTRACKED, f"ListUserSessions on an untracked pool answered {own!r}"
    admin = _rejection(lambda: idp.admin_list_user_sessions(UserPoolId=pool_id, Username=user))
    assert admin == UNTRACKED, f"AdminListUserSessions on an untracked pool answered {admin!r}"

    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20},
    )
    after = sign_in()
    sid = _token_claims(after["AccessToken"]).get("sid", "")
    assert re.fullmatch(r"tkn[a-z0-9]{25}", sid), f"a tracked sign-in carries sid {sid!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    while True:
        sessions = idp.list_user_sessions(AccessToken=after["AccessToken"])["Sessions"]
        current = {s["SessionId"]: s.get("IsCurrentSession") for s in sessions}
        if sid in current:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the tracked session never appeared among {len(current)} listed")
        time.sleep(2)
    assert current[sid] is True, f"the caller's own session is listed with IsCurrentSession {current[sid]!r}"
    entry = next(s for s in sessions if s["SessionId"] == sid)
    assert (entry.get("SessionType"), entry.get("ClientId")) == ("TOKEN", app), (
        f"the listed session has type {entry.get('SessionType')!r} and another app client"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
