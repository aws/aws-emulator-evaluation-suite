"""change-password-wrong-previous-rejected-and-listed-newest-first."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-wrong-previous-rejected-and-listed-newest-first"
GROUP = "auth-events"
SERVICES = ["cognito-idp"]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


def _event_id(token: str) -> str:
    """The ``event_id`` claim of a user pool JWT."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["event_id"]


def _summary(events: list) -> list:
    """Each event as (type, response, challenge results), in listed order."""
    return [(e["EventType"], e["EventResponse"],
             [(c["ChallengeName"], c["ChallengeResponse"]) for c in e.get("ChallengeResponses", [])])
            for e in events]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ChangePassword with a wrong previous password is refused and leaves the password as it was;
    the user's event history then lists every attempt newest first, the refusal among them.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-adaptive-authentication.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwchg-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id has the shape {re.sub(r'[0-9A-Za-z]', 'x', pool_id)!r}"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-pwchg-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-z0-9]{1,128}", client_id), (
        f"the app client id has {len(client_id)} characters, not all lowercase alphanumerics"
    )

    user = ctx.unique_name("sim2real-pwchg-user-")
    first_pw = f"Pw1!{uuid.uuid4().hex}"
    second_pw = f"Pw2!{uuid.uuid4().hex}"
    idp.sign_up(ClientId=client_id, Username=user, Password=first_pw)
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=user)

    def sign_in(password: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )["AuthenticationResult"]

    first = sign_in(first_pw)
    first_event = _event_id(first["IdToken"])

    wrong = _refusal(lambda: idp.change_password(
        PreviousPassword=first_pw + "x", ProposedPassword=second_pw,
        AccessToken=first["AccessToken"],
    ))
    assert wrong == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a wrong previous password was answered {wrong!r}"
    )
    # The first password still being current is what lets the correct change succeed.
    idp.change_password(
        PreviousPassword=first_pw, ProposedPassword=second_pw, AccessToken=first["AccessToken"]
    )
    stale = _refusal(lambda: sign_in(first_pw))
    assert stale == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the replaced password was answered {stale!r}"
    )
    last_event = _event_id(sign_in(second_pw)["IdToken"])
    assert last_event != first_event, "two sign-ins carried the same event id"

    def history() -> list:
        return idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user)["AuthEvents"]

    # Events are recorded asynchronously; read until all six attempts are listed.
    left = ctx.time_left()
    budget = 120.0 if left is None else min(120.0, max(10.0, left - 60))
    deadline = time.monotonic() + budget
    events = history()
    while len(events) < 6:
        assert time.monotonic() < deadline, f"only {_summary(events)!r} was listed"
        time.sleep(2)
        events = history()

    password_ok = [("Password", "Success")]
    password_bad = [("Password", "Failure")]
    assert _summary(events) == [
        ("SignIn", "Pass", password_ok),
        ("SignIn", "Fail", password_bad),
        ("PasswordChange", "Pass", []),
        ("PasswordChange", "Fail", []),
        ("SignIn", "Pass", password_ok),
        ("SignUp", "Pass", []),
    ], f"the history newest first was {_summary(events)!r}"
    ids = [e["EventId"] for e in events]
    assert len(set(ids)) == 6, f"{len(set(ids))} distinct ids among six events"
    assert ids[0] == last_event, "the newest event is not the sign-in with the new password"
    assert ids[4] == first_event, "the fifth event is not the sign-in that preceded the changes"
    stamps = [e["CreationDate"] for e in events]
    assert stamps == sorted(stamps, reverse=True), f"CreationDate is not newest first: {stamps!r}"
    again = history()
    assert [e["EventId"] for e in again] == ids, "a second read of the history changed it"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
