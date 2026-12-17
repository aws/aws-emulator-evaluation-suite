"""admin-revoke-user-session-of-another-users-session-rejected."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-revoke-user-session-of-another-users-session-rejected"
GROUP = "user-sessions"
SERVICES = ["cognito-idp"]

TKN = re.compile(r"^tkn[a-z0-9]{25}$")


def _remove(undo, *already_gone: str):
    """Cleanup callable; ``already_gone`` codes count as deleted, anything else is raised."""

    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return step


def _refusal_of(fn) -> tuple[str, str]:
    """The error code and message ``fn`` fails with; if it succeeds the check fails."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, it returned {out!r}")


def _sid_claim(jwt: str) -> str:
    mid = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(mid + "=" * (-len(mid) % 4))).get("sid", "")


def _ids_until(idp, pool: str, user: str, want: set, ctx) -> set:
    """Poll one user's admin listing until its session ids equal ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 30, 90) if left else 90)
    while True:
        ids = {s["SessionId"] for s in
               idp.admin_list_user_sessions(UserPoolId=pool, Username=user)["Sessions"]}
        if ids == want:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"the user listed {len(ids)} session(s), expected {len(want)}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An admin revoke that names one user with another user's session id is refused and leaves
    that session usable; naming its owner instead revokes it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-xuser-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                           "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-xuser-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_session_configuration(
        UserPoolId=pool, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 20})

    owner = ctx.unique_name("sim2real-xuser-owner-")
    bystander = ctx.unique_name("sim2real-xuser-other-")
    pin = f"Xu-{uuid.uuid4().hex}1&"
    for person in (owner, bystander):
        idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=pin, Permanent=True)

    def tokens_for(person: str) -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": person, "PASSWORD": pin})["AuthenticationResult"]

    held = tokens_for(owner)
    other_held = tokens_for(bystander)
    target = _sid_claim(held["AccessToken"])
    other_sid = _sid_claim(other_held["AccessToken"])
    assert TKN.match(target) and TKN.match(other_sid), (
        f"sid claims were {len(target)} and {len(other_sid)} chars, not tkn + 25")
    _ids_until(idp, pool, owner, {target}, ctx)
    _ids_until(idp, pool, bystander, {other_sid}, ctx)

    wrong = _refusal_of(lambda: idp.admin_revoke_user_session(
        UserPoolId=pool, Username=bystander, SessionId=target))
    assert wrong == ("ResourceNotFoundException", "Session not found."), (
        f"revoking a session under a user who does not own it gave {wrong!r}")

    kept = idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": held["RefreshToken"]})["AuthenticationResult"]
    assert _sid_claim(kept["AccessToken"]) == target, "the refused revoke disturbed the owner's session"
    _ids_until(idp, pool, owner, {target}, ctx)
    _ids_until(idp, pool, bystander, {other_sid}, ctx)

    idp.admin_revoke_user_session(UserPoolId=pool, Username=owner, SessionId=target)
    gone = _refusal_of(lambda: idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": held["RefreshToken"]}))
    assert gone == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing after the owner-named revoke gave {gone!r}")
    _ids_until(idp, pool, owner, set(), ctx)
    assert idp.get_user(AccessToken=other_held["AccessToken"])["Username"] == bystander, (
        "the other user's session stopped working after the owner's session was revoked")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
