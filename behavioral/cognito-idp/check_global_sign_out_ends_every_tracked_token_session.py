"""global-sign-out-ends-every-tracked-token-session."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-sign-out-ends-every-tracked-token-session"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Meadow-Falcon-29!ridge"
TOKEN_SID = re.compile(r"tkn[a-z0-9]{25}")


def _sid_claim(token: str) -> str:
    """The sid claim of a JWT, decoded without signature verification."""
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))).get("sid", "")


def _expect_refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _cleanup_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _converge(ctx, idp, pool_id: str, user: str, want: set) -> None:
    """Poll AdminListUserSessions until the user's listed session ids equal ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    while True:
        ids = {s["SessionId"] for s in
               idp.admin_list_user_sessions(UserPoolId=pool_id, Username=user)["Sessions"]}
        if ids == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the user's listing settled at {len(ids)} sessions, not {len(want)}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With session tracking on, GlobalSignOut from one session revokes every token session of the
    user, on every app client, and leaves no session listed; a later sign-in starts a fresh one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-gso-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _cleanup_pool(idp, pid))

    flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    web = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-gso-web-"), ExplicitAuthFlows=flows,
    )["UserPoolClient"]["ClientId"]
    mobile = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-gso-mob-"), ExplicitAuthFlows=flows,
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 10},
    )

    user = ctx.unique_name("gso-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=PASSPHRASE,
                                Permanent=True)

    def sign_in(client_id: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": PASSPHRASE},
        )["AuthenticationResult"]

    on_web, on_mobile = sign_in(web), sign_in(mobile)
    sids = {_sid_claim(on_web["AccessToken"]), _sid_claim(on_mobile["AccessToken"])}
    assert len(sids) == 2 and all(TOKEN_SID.fullmatch(s) for s in sids), (
        "sign-ins on two app clients did not open two token sessions with tkn-form ids"
    )
    _converge(ctx, idp, pool_id, user, sids)

    # Both sessions work before the sign-out: the web access token resolves to its user and the
    # mobile refresh token renews within its own session.
    assert idp.get_user(AccessToken=on_web["AccessToken"])["Username"] == user, (
        "the signing-out session's access token did not resolve to its user beforehand"
    )
    renewed = idp.initiate_auth(
        ClientId=mobile, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": on_mobile["RefreshToken"]},
    )["AuthenticationResult"]
    assert _sid_claim(renewed["AccessToken"]) == _sid_claim(on_mobile["AccessToken"]), (
        "a refresh before GlobalSignOut did not stay in the mobile session"
    )

    idp.global_sign_out(AccessToken=on_web["AccessToken"])

    for client_id, result in ((web, on_web), (mobile, on_mobile)):
        got = _expect_refusal(lambda c=client_id, r=result: idp.initiate_auth(
            ClientId=c, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": r["RefreshToken"]}))
        assert got == ("NotAuthorizedException", "Refresh Token has been revoked"), (
            f"a refresh after GlobalSignOut answered {got!r}"
        )
    for label, token in (("signing-out", on_web["AccessToken"]),
                         ("other client's", on_mobile["AccessToken"])):
        access = _expect_refusal(lambda t=token: idp.get_user(AccessToken=t))
        assert access == ("NotAuthorizedException", "Access Token has been revoked"), (
            f"the {label} access token after GlobalSignOut answered {access!r}"
        )
    _converge(ctx, idp, pool_id, user, set())

    fresh = sign_in(mobile)
    fresh_sid = _sid_claim(fresh["AccessToken"])
    assert TOKEN_SID.fullmatch(fresh_sid) and fresh_sid not in sids, (
        "the sign-in after GlobalSignOut did not open a new session"
    )
    _converge(ctx, idp, pool_id, user, {fresh_sid})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
