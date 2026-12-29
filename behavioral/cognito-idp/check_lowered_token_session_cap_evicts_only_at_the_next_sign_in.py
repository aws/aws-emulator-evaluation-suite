"""lowered-token-session-cap-evicts-only-at-the-next-sign-in."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lowered-token-session-cap-evicts-only-at-the-next-sign-in"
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
    """Poll AdminListUserSessions until its token sessions are exactly ``expected``."""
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Lowering MaxPerUser from 4 to 2 evicts nothing, nor do refreshes; the next sign-in leaves only
    itself and the most recently used session, and the evicted refresh tokens are refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-lowered-cap-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 4}
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="lowered-cap-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user, secret = "paulo-santos", "Tq7!" + secrets.token_hex(12)
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret},
        )["AuthenticationResult"]

    def refresh(token: str) -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH", AuthParameters={"REFRESH_TOKEN": token},
        )["AuthenticationResult"]

    first, second, third, fourth = sign_in(), sign_in(), sign_in(), sign_in()
    sid = {n: _sid(t["AccessToken"]) for n, t in
           (("first", first), ("second", second), ("third", third), ("fourth", fourth))}
    assert len(set(sid.values())) == 4, f"four sign-ins gave {len(set(sid.values()))} distinct sids"
    _await_sessions(idp, pool_id, user, set(sid.values()), ctx)

    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 2}
    )
    stored = idp.get_user_pool_session_configuration(UserPoolId=pool_id)
    assert (stored["UserSessionTracking"], stored["TokenSession"]) == ("ENABLED", {"MaxPerUser": 2}), (
        f"the pool reads {stored['UserSessionTracking']!r} {stored['TokenSession']!r}"
    )

    # Refreshing the first and then the second session makes the second the most recently used.
    for name, held in (("first", first), ("second", second)):
        got = _sid(refresh(held["RefreshToken"])["AccessToken"])
        assert got == sid[name], f"refreshing the {name} session came back under another sid"
    _await_sessions(idp, pool_id, user, set(sid.values()), ctx)

    fifth = sign_in()
    fifth_sid = _sid(fifth["AccessToken"])
    assert fifth_sid not in sid.values(), "the sign-in after lowering the cap reused a session id"
    _await_sessions(idp, pool_id, user, {sid["second"], fifth_sid}, ctx)

    for name, held in (("first", first), ("third", third), ("fourth", fourth)):
        got = _refusal(lambda h=held: refresh(h["RefreshToken"]))
        assert got == ("NotAuthorizedException", "Refresh Token has been revoked"), (
            f"refreshing the evicted {name} session gave {got!r}"
        )
    assert _sid(refresh(second["RefreshToken"])["AccessToken"]) == sid["second"], (
        "the most recently used session did not refresh under its own sid"
    )
    assert _sid(refresh(fifth["RefreshToken"])["AccessToken"]) == fifth_sid, (
        "the newest session did not refresh under its own sid"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
