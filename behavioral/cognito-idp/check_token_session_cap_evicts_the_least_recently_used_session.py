"""token-session-cap-evicts-the-least-recently-used-session."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-session-cap-evicts-the-least-recently-used-session"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Orbit-Maple-62!delta"
SID_FORM = re.compile(r"^tkn[a-z0-9]{25}$")
CAP = 2


def _claims(jwt: str) -> dict:
    """The decoded payload of a JWT, read without verifying it."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _remove_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed_sids(idp, pool_id: str, user: str) -> set:
    out = idp.admin_list_user_sessions(UserPoolId=pool_id, Username=user)
    return {s["SessionId"] for s in out.get("Sessions", [])}


def _await_sids(ctx, idp, pool_id: str, user: str, want: set) -> set:
    """Poll AdminListUserSessions until it lists exactly ``want``; the list is eventually consistent."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    seen = _listed_sids(idp, pool_id, user)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"the user's sessions settled at {len(seen)} ids, not the {len(want)} expected")
        time.sleep(2)
        seen = _listed_sids(idp, pool_id, user)
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """At the per-user token session cap, a new sign-in succeeds and evicts the least recently used
    session: its refresh token stops working while a refreshed older session and the new one live.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-sescap-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _remove_pool(idp, pid))

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-sescap-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": CAP},
    )
    conf = idp.get_user_pool_session_configuration(UserPoolId=pool_id)
    assert (conf["UserSessionTracking"], conf["TokenSession"]["MaxPerUser"]) == ("ENABLED", CAP), (
        f"the pool reads back tracking {conf.get('UserSessionTracking')!r}, "
        f"cap {conf.get('TokenSession')!r}"
    )

    user = ctx.unique_name("sescap-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=PASSPHRASE,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": PASSPHRASE},
        )["AuthenticationResult"]

    def refresh(result: dict) -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": result["RefreshToken"]},
        )["AuthenticationResult"]

    oldest = sign_in()
    middle = sign_in()
    sid_oldest = _claims(oldest["AccessToken"]).get("sid", "")
    sid_middle = _claims(middle["AccessToken"]).get("sid", "")
    for sid in (sid_oldest, sid_middle):
        assert SID_FORM.match(sid), f"a tracked sign-in carries sid {sid!r}, not a token session id"
    assert sid_oldest != sid_middle, "two sign-ins share one session id"
    _await_sids(ctx, idp, pool_id, user, {sid_oldest, sid_middle})

    # Refreshing the oldest session makes the middle one the least recently used.
    renewed = refresh(oldest)
    assert _claims(renewed["AccessToken"]).get("sid") == sid_oldest, (
        "a refresh moved the session to a new sid instead of extending it"
    )

    newest = sign_in()
    sid_newest = _claims(newest["AccessToken"]).get("sid", "")
    assert SID_FORM.match(sid_newest), f"the sign-in at the cap carries sid {sid_newest!r}"
    assert sid_newest not in (sid_oldest, sid_middle), "the sign-in at the cap reused a session id"

    evicted = _refusal(lambda: refresh(middle))
    assert evicted == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the least recently used session after eviction answered {evicted!r}"
    )
    for name, result, sid in (("refreshed", oldest, sid_oldest), ("newest", newest, sid_newest)):
        again = refresh(result)
        assert _claims(again["AccessToken"]).get("sid") == sid, f"the {name} session lost its sid"
        me = idp.get_user(AccessToken=again["AccessToken"])
        assert me["Username"] == user, f"the {name} session's token resolves to another user"

    _await_sids(ctx, idp, pool_id, user, {sid_oldest, sid_newest})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
