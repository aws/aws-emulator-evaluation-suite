"""token-session-cap-evicts-the-least-recently-used-session-on-sign-in."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-session-cap-evicts-the-least-recently-used-session-on-sign-in"
GROUP = "session-management"
SERVICES = ["cognito-idp"]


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


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _session_of(jwt: str) -> str:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["sid"]


def _until_listed(idp, pool_id: str, username: str, want: set, ctx) -> None:
    """Poll AdminListUserSessions until it lists exactly ``want``; raise when the wait runs out."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(10.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        listed = {s["SessionId"] for s in
                  idp.admin_list_user_sessions(UserPoolId=pool_id, Username=username)["Sessions"]}
        if listed == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s {len(listed)} session(s) are listed, {len(listed & want)} of "
                f"the {len(want)} expected; unexpected ones: {len(listed - want)}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxPerUser 3, a fourth sign-in succeeds and evicts the least recently used session:
    a session refreshed since survives, and the evicted session's refresh token is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cap-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 3}
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="session-cap-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username, password = "martha-rivera", f"Cc3%{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]

    def refresh(token: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": token},
        )["AuthenticationResult"]

    oldest, stale, newest = sign_in(), sign_in(), sign_in()
    sids = {name: _session_of(t["AccessToken"])
            for name, t in (("oldest", oldest), ("stale", stale), ("newest", newest))}
    _until_listed(idp, pool_id, username, set(sids.values()), ctx)

    # The refresh makes the first session the most recently used, so the second is now the LRU.
    assert _session_of(refresh(oldest["RefreshToken"])["AccessToken"]) == sids["oldest"], (
        "the refreshed session came back under another sid"
    )
    fourth = sign_in()
    fourth_sid = _session_of(fourth["AccessToken"])
    assert fourth_sid not in sids.values(), "the fourth sign-in reused an existing session id"

    _until_listed(idp, pool_id, username, {sids["oldest"], sids["newest"], fourth_sid}, ctx)
    got = _refused(lambda: refresh(stale["RefreshToken"]))
    assert got == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the evicted session gave {got!r}"
    )
    assert _session_of(refresh(newest["RefreshToken"])["AccessToken"]) == sids["newest"], (
        "a session within the cap did not refresh under its own sid"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
