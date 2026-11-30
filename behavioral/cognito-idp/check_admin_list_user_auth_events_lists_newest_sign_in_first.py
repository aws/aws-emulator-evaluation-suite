"""admin-list-user-auth-events-lists-newest-sign-in-first."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-auth-events-lists-newest-sign-in-first"
GROUP = "auth-event-history"
SERVICES = ["cognito-idp"]

_SECRET = "Nw3$hTq8!Vbz"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(result)!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminListUserAuthEvents lists a user's sign-ins newest first: after a pass, a wrong password
    and a pass, it reads Pass, Fail, Pass, and MaxResults=1 returns the event the last token names.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-adaptive-authentication.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authorder-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-authorder-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-authorder-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, TemporaryPassword=_SECRET, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)

    def sign_in(password: str):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=app_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    first = sign_in(_SECRET)["AuthenticationResult"]
    first_event = _claims(first["IdToken"])["event_id"]

    refused = _refusal(lambda: sign_in(_SECRET + "x"))
    assert refused == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a wrong password was answered {refused!r}"
    )

    last = sign_in(_SECRET)["AuthenticationResult"]
    last_event = _claims(last["IdToken"])["event_id"]
    assert _claims(last["AccessToken"])["event_id"] == last_event, (
        "the access and ID tokens of one sign-in name different events"
    )
    assert last_event != first_event, "two sign-ins carried the same event id"

    # Events are recorded asynchronously; read until all three attempts are listed.
    left = ctx.time_left()
    budget = 120.0 if left is None else min(120.0, max(10.0, left - 60))
    deadline = time.monotonic() + budget
    events = idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user)["AuthEvents"]
    while len(events) < 3:
        assert time.monotonic() < deadline, f"only {len(events)} of 3 attempts were listed"
        time.sleep(2)
        events = idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user)["AuthEvents"]

    assert [e["EventType"] for e in events] == ["SignIn"] * 3, (
        f"event types were {[e['EventType'] for e in events]!r}"
    )
    assert [e["EventResponse"] for e in events] == ["Pass", "Fail", "Pass"], (
        f"newest-first responses were {[e['EventResponse'] for e in events]!r}, "
        "expected Pass, Fail, Pass"
    )
    assert events[0]["EventId"] == last_event, "the first listed event is not the latest sign-in"
    assert events[2]["EventId"] == first_event, "the last listed event is not the earliest sign-in"
    stamps = [e["CreationDate"] for e in events]
    assert stamps == sorted(stamps, reverse=True), f"CreationDate is not newest first: {stamps!r}"

    newest = idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user, MaxResults=1)
    assert [e["EventId"] for e in newest["AuthEvents"]] == [last_event], (
        f"MaxResults=1 returned {len(newest['AuthEvents'])} event(s), not only the latest sign-in"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
