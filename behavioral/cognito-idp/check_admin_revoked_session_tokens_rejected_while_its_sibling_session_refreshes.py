"""admin-revoked-session-tokens-rejected-while-its-sibling-session-refreshes."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-revoked-session-tokens-rejected-while-its-sibling-session-refreshes"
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


def _sid(jwt: str) -> str:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sid"]


def _listed_until(idp, pool_id, username, want: set, ctx) -> None:
    """Poll AdminListUserSessions until it lists exactly ``want``; raise when the wait runs out."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(10.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        got = {s["SessionId"] for s in
               idp.admin_list_user_sessions(UserPoolId=pool_id, Username=username)["Sessions"]}
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s the user lists {len(got)} session(s); expected {len(want)}, "
                f"{len(got & want)} of them among those listed"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminRevokeUserSession revokes exactly one session: its refresh and access tokens are refused
    and it leaves the listing, while the user's other session still refreshes under its own sid.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-user-sessions.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-revoke-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    idp.set_user_pool_session_configuration(
        UserPoolId=pool_id, UserSessionTracking="ENABLED", TokenSession={"MaxPerUser": 5}
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="revoke-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username, password = "mary-major", f"Bb2#{uuid.uuid4().hex}"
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

    doomed, kept = sign_in(), sign_in()
    doomed_sid, kept_sid = _sid(doomed["AccessToken"]), _sid(kept["AccessToken"])
    _listed_until(idp, pool_id, username, {doomed_sid, kept_sid}, ctx)
    assert _sid(refresh(doomed["RefreshToken"])["AccessToken"]) == doomed_sid, (
        "the session to be revoked did not refresh under its own sid before the revocation"
    )

    answer = idp.admin_revoke_user_session(
        UserPoolId=pool_id, Username=username, SessionId=doomed_sid
    )
    assert set(answer) <= {"ResponseMetadata"}, f"AdminRevokeUserSession returned {sorted(answer)!r}"

    got = _refused(lambda: refresh(doomed["RefreshToken"]))
    assert got == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing the revoked session gave {got!r}"
    )
    got = _refused(lambda: idp.get_user(AccessToken=doomed["AccessToken"]))
    assert got == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"the revoked session's access token gave {got!r}"
    )

    survivor = refresh(kept["RefreshToken"])
    assert _sid(survivor["AccessToken"]) == kept_sid, "the surviving session refreshed under another sid"
    me = idp.get_user(AccessToken=kept["AccessToken"])
    assert me["Username"] == username, f"the surviving access token resolved {me['Username']!r}"
    _listed_until(idp, pool_id, username, {kept_sid}, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
