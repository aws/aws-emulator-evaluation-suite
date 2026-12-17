"""admin-revoke-user-session-ends-only-that-session."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-revoke-user-session-ends-only-that-session"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

SESSION_ID = re.compile(r"^tkn[a-z0-9]{25}$")


def _undo_on_cleanup(undo, *gone: str):
    """A cleanup that treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what it returned."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _listed(idp, pool: str, user: str) -> dict:
    out = idp.admin_list_user_sessions(UserPoolId=pool, Username=user)
    return {s["SessionId"]: s for s in out["Sessions"]}


def _await_listing(idp, pool: str, user: str, want: set, ctx) -> dict:
    """Poll the admin listing until exactly the sessions in ``want`` are listed."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 30, 90) if left else 90)
    while True:
        seen = _listed(idp, pool, user)
        if set(seen) == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"listing held {len(seen)} session(s), not the {len(want)} expected")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With session tracking on, each sign-in is its own listed token session; an admin revoke of
    one ends its refresh and access tokens and drops it from the listing, while the other lives.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-sess-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo_on_cleanup(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                    "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-sess-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    configured = idp.set_user_pool_session_configuration(
        UserPoolId=pool, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20})
    assert configured["UserSessionTracking"] == "ENABLED", (
        f"tracking after enabling was {configured['UserSessionTracking']!r}")

    user = ctx.unique_name("sim2real-sess-user-")
    secret = f"Sx-{uuid.uuid4().hex}9!"
    idp.admin_create_user(UserPoolId=pool, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=user, Password=secret, Permanent=True)

    def sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret})["AuthenticationResult"]

    first, second = sign_in(), sign_in()
    sid_a = _claims(first["AccessToken"]).get("sid", "")
    sid_b = _claims(second["AccessToken"]).get("sid", "")
    assert SESSION_ID.match(sid_a) and SESSION_ID.match(sid_b), (
        f"access-token sid claims have shapes {len(sid_a)}/{len(sid_b)} chars, not tkn + 25")
    assert sid_a != sid_b, "two separate sign-ins carried the same sid claim"
    assert _claims(first["IdToken"]).get("sid") == sid_a, "the ID token's sid differs from its access token's"

    listed = _await_listing(idp, pool, user, {sid_a, sid_b}, ctx)
    shapes = sorted((s["SessionType"], s["ClientId"] == app, s["IsCurrentSession"]) for s in listed.values())
    assert shapes == [("TOKEN", True, False)] * 2, (
        f"listed sessions as (type, own client, current) were {shapes!r}")

    idp.admin_revoke_user_session(UserPoolId=pool, Username=user, SessionId=sid_a)

    refused = _refusal(lambda: idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]}))
    assert refused == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the revoked session gave {refused!r}")
    profile = _refusal(lambda: idp.get_user(AccessToken=first["AccessToken"]))
    assert profile == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"the revoked session's access token on GetUser gave {profile!r}")

    renewed = idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": second["RefreshToken"]})["AuthenticationResult"]
    assert _claims(renewed["AccessToken"]).get("sid") == sid_b, (
        "a refresh of the surviving session minted a token outside that session")
    me = idp.get_user(AccessToken=renewed["AccessToken"])
    assert me["Username"] == user, f"the surviving session resolved to {me['Username']!r}"

    _await_listing(idp, pool, user, {sid_b}, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
