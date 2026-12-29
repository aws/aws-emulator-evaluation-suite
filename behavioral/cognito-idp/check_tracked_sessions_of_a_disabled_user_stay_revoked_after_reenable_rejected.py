"""tracked-sessions-of-a-disabled-user-stay-revoked-after-reenable-rejected."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tracked-sessions-of-a-disabled-user-stay-revoked-after-reenable-rejected"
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
    """Poll AdminListUserSessions until the user's token sessions are exactly ``expected``."""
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With session tracking on, AdminDisableUser ends every token session of that user: after
    AdminEnableUser its old refresh tokens are refused and none is listed, while another user's live on.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-disable-sessions-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20}
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="disable-sessions-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    secret = "Hw4$" + secrets.token_hex(12)
    target, bystander = "jane-doe", "richard-roe"
    for name in (target, bystander):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=secret,
                                    Permanent=True)

    def sign_in(name: str) -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": secret},
        )["AuthenticationResult"]

    def refresh(token: str) -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH", AuthParameters={"REFRESH_TOKEN": token},
        )["AuthenticationResult"]

    phone, laptop, other = sign_in(target), sign_in(target), sign_in(bystander)
    target_sids = {_sid(phone["AccessToken"]), _sid(laptop["AccessToken"])}
    other_sid = _sid(other["AccessToken"])
    _await_sessions(idp, pool_id, target, target_sids, ctx)
    _await_sessions(idp, pool_id, bystander, {other_sid}, ctx)
    # Positive control: before the disable, the target's refresh token works.
    assert _sid(refresh(phone["RefreshToken"])["AccessToken"]) == _sid(phone["AccessToken"]), (
        "the target's session did not refresh under its own sid before the disable"
    )

    idp.admin_disable_user(UserPoolId=pool_id, Username=target)
    got = _refusal(lambda: idp.admin_list_user_sessions(UserPoolId=pool_id, Username=target))
    assert got == ("NotAuthorizedException", "User is disabled."), (
        f"listing a disabled user's sessions gave {got!r}"
    )
    idp.admin_enable_user(UserPoolId=pool_id, Username=target)
    enabled = idp.admin_get_user(UserPoolId=pool_id, Username=target)["Enabled"]
    assert enabled is True, f"AdminGetUser reads Enabled {enabled!r} after AdminEnableUser"

    for label, held in (("phone", phone), ("laptop", laptop)):
        got = _refusal(lambda h=held: refresh(h["RefreshToken"]))
        assert got == ("NotAuthorizedException", "Refresh Token has been revoked"), (
            f"refreshing the {label} session after disable and re-enable gave {got!r}"
        )
    got = _refusal(lambda: idp.get_user(AccessToken=laptop["AccessToken"]))
    assert got == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"GetUser with an access token issued before the disable gave {got!r}"
    )
    _await_sessions(idp, pool_id, target, set(), ctx)

    assert _sid(refresh(other["RefreshToken"])["AccessToken"]) == other_sid, (
        "another user's session did not survive the target's disable"
    )
    _await_sessions(idp, pool_id, bystander, {other_sid}, ctx)

    # Restore: once enabled, the same sign-in starts a fresh, listed session.
    again = sign_in(target)
    again_sid = _sid(again["AccessToken"])
    assert again_sid not in target_sids, "the sign-in after re-enable reused a revoked session id"
    _await_sessions(idp, pool_id, target, {again_sid}, ctx)
    assert _sid(refresh(again["RefreshToken"])["AccessToken"]) == again_sid, (
        "the new session did not refresh under its own sid"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
