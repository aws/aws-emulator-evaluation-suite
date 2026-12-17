"""admin-list-user-sessions-names-each-sign-in-by-its-sid-claim."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-sessions-names-each-sign-in-by-its-sid-claim"
GROUP = "session-management"
SERVICES = ["cognito-idp"]

_SESSION_ID = re.compile(r"^tkn[a-z0-9]{25}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload of a JWT."""
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 30.0))


def _sessions_until(idp, pool_id, username, want: set, budget_s: float) -> list:
    """Poll AdminListUserSessions until its session ids equal ``want``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        sessions = idp.admin_list_user_sessions(UserPoolId=pool_id, Username=username)["Sessions"]
        if {s["SessionId"] for s in sessions} == want:
            return sessions
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s AdminListUserSessions listed "
                f"{len(sessions)} session(s), none or not all of the {len(want)} sign-ins"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With session tracking on, each admin sign-in is one TOKEN session listed under its sid claim;
    a refresh keeps that sid and adds no session, and a user who never signed in lists none.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-sess-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    cfg = idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20}
    )
    assert cfg["UserSessionTracking"] == "ENABLED", f"tracking answered {cfg!r}"
    read = idp.get_user_pool_session_configuration(UserPoolId=pool_id)
    assert (read["UserSessionTracking"], read["TokenSession"]["MaxPerUser"]) == ("ENABLED", 20), (
        f"GetUserPoolSessionConfiguration read back {read!r}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="session-list-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    password = f"Aa1!{uuid.uuid4().hex}"
    username = "jane-doe"
    idle_user = "john-doe"
    for name in (username, idle_user):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=name, Password=password, Permanent=True
        )

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]

    first, second = sign_in(), sign_in()
    sid_a = _claims(first["AccessToken"]).get("sid")
    sid_b = _claims(second["AccessToken"]).get("sid")
    assert sid_a and sid_b and sid_a != sid_b, (
        f"two sign-ins carried sid claims of shapes {bool(sid_a)!r}/{bool(sid_b)!r}, equal={sid_a == sid_b!r}"
    )
    assert _claims(first["IdToken"]).get("sid") == sid_a, "the ID token's sid differs from its access token's"

    sessions = _sessions_until(idp, pool_id, username, {sid_a, sid_b}, _wait_budget(ctx, 90))
    for s in sessions:
        assert _SESSION_ID.match(s["SessionId"]), f"session id of length {len(s['SessionId'])} is not tkn+25"
        assert s["SessionType"] == "TOKEN", f"an admin sign-in listed as {s['SessionType']!r}"
        assert s["ClientId"] == client_id, "a session names an app client other than the one signed in to"
        assert s["IsCurrentSession"] is False, f"IsCurrentSession was {s['IsCurrentSession']!r}"
        assert s.get("OriginSessionId") is None, "an API sign-in carries an OriginSessionId"

    refreshed = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    )["AuthenticationResult"]
    assert _claims(refreshed["AccessToken"]).get("sid") == sid_a, (
        "a refreshed access token carries a sid other than its session's"
    )
    # A later sign-in marks when the listing has caught up: once its session shows, a session
    # the earlier refresh had added would show too, so exactly three must be listed.
    sid_c = _claims(sign_in()["AccessToken"]).get("sid")
    assert sid_c and sid_c not in (sid_a, sid_b), "a third sign-in did not carry a new sid claim"
    want = {sid_a, sid_b, sid_c}
    _sessions_until(idp, pool_id, username, want, _wait_budget(ctx, 90))
    after = idp.admin_list_user_sessions(UserPoolId=pool_id, Username=username)["Sessions"]
    assert {s["SessionId"] for s in after} == want, (
        f"after a refresh and a third sign-in {len(after)} session(s) are listed, expected 3"
    )

    idle = idp.admin_list_user_sessions(UserPoolId=pool_id, Username=idle_user)
    assert idle["Sessions"] == [], f"a user who never signed in lists {len(idle['Sessions'])} session(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
