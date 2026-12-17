"""session-cap-evicts-session-refresh-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-cap-evicts-session-refresh-rejected"
GROUP = "session-tracking"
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _sessions(idp, pool_id: str, username: str) -> list:
    found, kwargs = [], {"UserPoolId": pool_id, "Username": username}
    while True:
        page = idp.admin_list_user_sessions(**kwargs)
        found.extend(page.get("Sessions", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _session_count_becomes(ctx, idp, pool_id, username, want: int) -> list:
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30)))
    while True:
        seen = _sessions(idp, pool_id, username)
        if len(seen) == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"user holds {len(seen)} tracked session(s), expected {want}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """With session tracking capped at one session per user, a second sign-in evicts the first
    session: its refresh token is refused while the newer session's refresh token still works.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SetUserPoolSessionConfiguration.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cap-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    applied = idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 1})
    assert (applied["UserSessionTracking"], applied["TokenSession"]["MaxPerUser"]) == (
        "ENABLED", 1), f"session configuration applied as {applied!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="signin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = "session-user"
    password = "Bb2#" + secrets.token_hex(12)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]

    def refresh(token: str):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": token},
        )["AuthenticationResult"]

    first = sign_in()["RefreshToken"]
    _session_count_becomes(ctx, idp, pool_id, username, 1)
    assert "AccessToken" in refresh(first), "the first session's refresh issued no access token"

    second = sign_in()["RefreshToken"]
    assert second != first, "the second sign-in returned the first session's refresh token"
    _session_count_becomes(ctx, idp, pool_id, username, 1)

    code, message = _refused(lambda: refresh(first))
    assert code == "NotAuthorizedException", f"refreshing the evicted session gave {code!r}"
    assert message == "Refresh Token has been revoked", (
        f"refreshing the evicted session gave message {message!r}")

    renewed = refresh(second)
    assert "AccessToken" in renewed, "the newer session's refresh issued no access token"
    me = idp.get_user(AccessToken=renewed["AccessToken"])
    assert me["Username"] == username, f"the renewed token resolved {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
