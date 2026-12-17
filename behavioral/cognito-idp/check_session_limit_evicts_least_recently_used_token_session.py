"""session-limit-evicts-least-recently-used-token-session."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-limit-evicts-least-recently-used-token-session"
GROUP = "sessions"
SERVICES = ["cognito-idp"]

_SESSION_ID = re.compile(r"^tkn[a-z0-9]{25}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _session_ids(idp, pool_id: str, user: str) -> set:
    ids, token = set(), None
    while True:
        page = idp.admin_list_user_sessions(
            UserPoolId=pool_id, Username=user, **({"NextToken": token} if token else {}))
        ids.update(s["SessionId"] for s in page.get("Sessions", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _await_sessions(idp, pool_id: str, user: str, want: set, budget_s: float = 60.0) -> set:
    """Poll the user's session list until it equals ``want``; the list is eventually consistent."""
    give_up = time.monotonic() + budget_s
    while True:
        seen = _session_ids(idp, pool_id, user)
        if seen == want or time.monotonic() > give_up:
            return seen
        time.sleep(2)


def _await_new_session(idp, pool_id: str, user: str, known: set, budget_s: float = 60.0) -> str:
    """Poll until exactly one session id beyond ``known`` is listed and return it."""
    give_up = time.monotonic() + budget_s
    while True:
        fresh = _session_ids(idp, pool_id, user) - known
        if len(fresh) == 1:
            new_id = fresh.pop()
            assert _SESSION_ID.match(new_id), f"a token session id was {new_id!r}"
            return new_id
        if time.monotonic() > give_up:
            raise AssertionError(f"after a sign-in, {len(fresh)} new session ids were listed")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With MaxPerUser 2, a third sign-in evicts the least recently used token session, not the
    oldest: the first session, refreshed after the second sign-in, survives and the second is evicted."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-sess-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-sess-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    applied = idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 2})
    assert (applied["UserSessionTracking"], applied["TokenSession"]["MaxPerUser"]) == (
        "ENABLED", 2), f"the session configuration applied was {applied!r}"

    user = ctx.unique_name("sim2real-behav-sess-user-")
    secret = f"Aa1!{secrets.token_hex(10)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                Permanent=True)

    def sign_in() -> str:
        result = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret})["AuthenticationResult"]
        return result["RefreshToken"]

    def refresh(token: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": token})

    refresh_tokens, session_ids = [], []
    for _ in range(2):
        refresh_tokens.append(sign_in())
        session_ids.append(_await_new_session(idp, pool_id, user, set(session_ids)))

    used = refresh(refresh_tokens[0])["AuthenticationResult"]
    assert used.get("AccessToken") and used.get("IdToken"), (
        f"refreshing the first sign-in before the limit was reached returned {sorted(used)!r}"
    )
    assert _await_sessions(idp, pool_id, user, set(session_ids)) == set(session_ids), (
        "refreshing the first sign-in changed the user's two listed sessions"
    )

    refresh_tokens.append(sign_in())
    session_ids.append(_await_new_session(idp, pool_id, user, set(session_ids)))
    kept = {session_ids[0], session_ids[2]}

    listed = _await_sessions(idp, pool_id, user, kept)
    assert listed == kept, (
        f"after the third sign-in the list holds the refreshed first session: "
        f"{session_ids[0] in listed}, the unused second: {session_ids[1] in listed}, "
        f"the third: {session_ids[2] in listed}"
    )

    evicted = _refusal(lambda: refresh(refresh_tokens[1]))
    assert evicted == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the least recently used session gave {evicted!r}"
    )
    for position in (0, 2):
        renewed = refresh(refresh_tokens[position])["AuthenticationResult"]
        assert renewed.get("AccessToken") and renewed.get("IdToken"), (
            f"refreshing sign-in {position + 1} returned members {sorted(renewed)!r}"
        )
    after = _await_sessions(idp, pool_id, user, kept)
    assert after == kept, (
        f"refreshing the kept sessions changed the list to {len(after)} sessions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
