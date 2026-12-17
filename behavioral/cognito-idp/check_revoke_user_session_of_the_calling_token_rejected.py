"""revoke-user-session-of-the-calling-token-rejected."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-user-session-of-the-calling-token-rejected"
GROUP = "session-management"
SERVICES = ["cognito-idp"]

_SID = re.compile(r"^tkn[a-z0-9]{25}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _sid(jwt: str):
    body = jwt.split(".")[1]
    body += "=" * (-len(body) % 4)
    return json.loads(base64.urlsafe_b64decode(body)).get("sid")


def _wait_for(read, ok, label: str, ctx, cap_s: float = 60.0):
    """Repeat ``read`` until ``ok`` accepts its value; the last value is quoted on timeout."""
    left = ctx.time_left()
    span = min(cap_s, left - 20) if left is not None else cap_s
    stop = time.monotonic() + max(span, 5.0)
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen; last read {seen!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A signed-in user cannot revoke the session its own access token belongs to, and that session
    stays usable; the same token may still revoke the user's other session.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RevokeUserSession.html
    """
    cip = ctx.client("cognito-idp")
    created = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-selfrev-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
    )["UserPool"]
    upid = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=upid), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"[\w-]+_[0-9a-zA-Z]+", upid), f"pool id shape unexpected: {upid!r}"

    app = cip.create_user_pool_client(
        UserPoolId=upid,
        ClientName=ctx.unique_name("sim2real-selfrev-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]+", app), f"client id shape unexpected: {app!r}"

    answered = cip.set_user_pool_session_configuration(
        UserPoolId=upid, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 5}
    )
    assert answered.get("UserSessionTracking") == "ENABLED", f"enable answered {answered!r}"
    stored = cip.get_user_pool_session_configuration(UserPoolId=upid)
    assert stored.get("UserSessionTracking") == "ENABLED", (
        f"session tracking reads back as {stored.get('UserSessionTracking')!r}"
    )

    member = ctx.unique_name("sim2real-member-")
    secret = f"Zz9#{uuid.uuid4().hex}"
    cip.admin_create_user(UserPoolId=upid, Username=member, MessageAction="SUPPRESS")
    cip.admin_set_user_password(UserPoolId=upid, Username=member, Password=secret, Permanent=True)

    def login() -> dict:
        return cip.initiate_auth(
            ClientId=app,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": member, "PASSWORD": secret},
        )["AuthenticationResult"]

    mine, other = login(), login()
    mine_sid, other_sid = _sid(mine["AccessToken"]), _sid(other["AccessToken"])
    for label, value in (("caller", mine_sid), ("other", other_sid)):
        assert isinstance(value, str) and _SID.match(value), (
            f"{label} access token's sid claim has an unexpected shape: {value!r}"
        )

    def tracked() -> set:
        rows = cip.admin_list_user_sessions(UserPoolId=upid, Username=member)["Sessions"]
        return {r["SessionId"] for r in rows if r.get("SessionType") == "TOKEN"}

    _wait_for(tracked, lambda ids: ids == {mine_sid, other_sid}, "both sessions listed", ctx)

    got = _refused(
        lambda: cip.revoke_user_session(AccessToken=mine["AccessToken"], SessionId=mine_sid)
    )
    assert got == (
        "ForbiddenException",
        "The current session cannot be revoked with RevokeUserSession.",
    ), (
        f"revoking the calling session answered {got!r}"
    )

    # The legal revoke of the other session is the control: once the listing shows it gone, a
    # revocation the refused call had started would show too, so the caller's session must still
    # be listed beside that removal.
    cip.revoke_user_session(AccessToken=mine["AccessToken"], SessionId=other_sid)
    after = _wait_for(
        tracked, lambda ids: other_sid not in ids, "the other session leaving the listing", ctx
    )
    assert after == {mine_sid}, f"after the other session's revocation the listing holds {after!r}"
    got = _refused(lambda: cip.get_user(AccessToken=other["AccessToken"]))
    assert got == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"the other session's access token answered {got!r} after its revocation"
    )

    who = cip.get_user(AccessToken=mine["AccessToken"])
    assert who["Username"] == member, f"the caller's token now names {who['Username']!r}"
    renewed = cip.initiate_auth(
        ClientId=app,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": mine["RefreshToken"]},
    )["AuthenticationResult"]
    assert _sid(renewed["AccessToken"]) == mine_sid, "refreshing the kept session changed its sid"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
