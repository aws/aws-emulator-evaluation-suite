"""admin-revoke-user-session-ends-only-the-targeted-session."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-revoke-user-session-ends-only-the-targeted-session"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Harbor-Violet-35!stone"
TOKEN_SID = re.compile(r"tkn[a-z0-9]{25}")


def _session_of(token: str) -> str:
    """The sid claim carried by a user pool token."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("sid", "")


def _denial(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _delete_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_for_listing(ctx, idp, pool_id: str, user: str, want: set) -> None:
    """Poll AdminListUserSessions until exactly ``want`` is listed."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    while True:
        sessions = idp.admin_list_user_sessions(UserPoolId=pool_id, Username=user)["Sessions"]
        listed = {s["SessionId"] for s in sessions}
        if listed == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"AdminListUserSessions settled at {len(listed)} ids, not {len(want)}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AdminRevokeUserSession ends one tracked session: its access and refresh tokens are refused
    and it leaves the listing, while the user's other session keeps working.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-admrev-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-admrev-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 5},
    )

    user = ctx.unique_name("admrev-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=PASSPHRASE,
                                Permanent=True)

    def password_sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": PASSPHRASE},
        )["AuthenticationResult"]

    keep, target = password_sign_in(), password_sign_in()
    keep_sid, target_sid = _session_of(keep["AccessToken"]), _session_of(target["AccessToken"])
    assert TOKEN_SID.fullmatch(keep_sid) and TOKEN_SID.fullmatch(target_sid), (
        "tracked sign-ins did not carry tkn-form token session ids"
    )
    assert _session_of(target["IdToken"]) == target_sid, "the ID token names a different session"
    _wait_for_listing(ctx, idp, pool_id, user, {keep_sid, target_sid})

    # The targeted session's access token works before the revoke.
    assert idp.get_user(AccessToken=target["AccessToken"])["Username"] == user, (
        "the targeted session's access token did not resolve to its user before the revoke"
    )

    idp.admin_revoke_user_session(UserPoolId=pool_id, Username=user, SessionId=target_sid)

    access = _denial(lambda: idp.get_user(AccessToken=target["AccessToken"]))
    assert access == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"the revoked session's access token answered {access!r}"
    )
    refresh = _denial(lambda: idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": target["RefreshToken"]}))
    assert refresh == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"the revoked session's refresh token answered {refresh!r}"
    )
    _wait_for_listing(ctx, idp, pool_id, user, {keep_sid})

    assert idp.get_user(AccessToken=keep["AccessToken"])["Username"] == user, (
        "the untouched session's access token stopped working"
    )
    renewed = idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": keep["RefreshToken"]},
    )["AuthenticationResult"]
    assert _session_of(renewed["AccessToken"]) == keep_sid, "the untouched session changed its sid"

    again = _denial(lambda: idp.admin_revoke_user_session(
        UserPoolId=pool_id, Username=user, SessionId=target_sid))
    assert again == ("ResourceNotFoundException", "Session not found."), (
        f"revoking the already revoked session answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
