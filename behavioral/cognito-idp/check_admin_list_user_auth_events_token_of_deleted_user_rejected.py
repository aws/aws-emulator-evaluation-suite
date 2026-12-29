"""admin-list-user-auth-events-token-of-deleted-user-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-auth-events-token-of-deleted-user-rejected"
GROUP = "auth-event-history"
SERVICES = ["cognito-idp"]

_PASSWORD = "Tz6!mWq3#Jdk"
_EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(answer)!r}")


def _event_of(id_token: str) -> str:
    """The event_id claim of an ID token, which names the sign-in's auth event."""
    segment = id_token.split(".")[1]
    payload = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    event = payload.get("event_id")
    assert isinstance(event, str) and _EVENT_ID.fullmatch(event), (
        f"the ID token's event_id is not a lowercase UUID ({type(event).__name__}, "
        f"{len(event) if isinstance(event, str) else 0} chars)"
    )
    return event


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A NextToken keeps its place in a user's history as newer sign-ins land, is refused with
    UserNotFoundException once the user is deleted, and pages none of the old events for a new
    user given the same name.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminListUserAuthEvents.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-settings-adaptive-authentication.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-evtoken-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-evtoken-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
            "ResourceNotFoundException",
        )
    )

    name = ctx.unique_name("sim2real-evtoken-user-")

    def make_user() -> None:
        idp.admin_create_user(
            UserPoolId=pool_id, Username=name, TemporaryPassword=_PASSWORD, MessageAction="SUPPRESS"
        )

    def drop_user() -> None:
        idp.admin_delete_user(UserPoolId=pool_id, Username=name)

    make_user()
    ctx.on_cleanup(_teardown(drop_user, "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=name, Password=_PASSWORD, Permanent=True
    )

    def sign_in() -> str:
        answer = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=app_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _PASSWORD},
        )
        assert "AuthenticationResult" in answer, f"sign-in returned {sorted(answer)!r}"
        return _event_of(answer["AuthenticationResult"]["IdToken"])

    def listed(**extra) -> dict:
        return idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=name, **extra)

    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(10.0, min(120.0, left - 90))

    def history_holding(count: int) -> list:
        """Read the whole history until it lists ``count`` events; events are recorded async."""
        deadline = time.monotonic() + wait_s
        events = listed()["AuthEvents"]
        while len(events) < count:
            assert time.monotonic() < deadline, f"{len(events)} of {count} sign-ins were listed"
            time.sleep(2)
            events = listed()["AuthEvents"]
        return events

    oldest = sign_in()
    middle = sign_in()
    assert oldest != middle, "two sign-ins carried one event id"
    history_holding(2)

    head = listed(MaxResults=1)
    for event in head["AuthEvents"]:
        listed_id = event.get("EventId")
        assert isinstance(listed_id, str) and _EVENT_ID.fullmatch(listed_id), (
            f"a listed EventId is not a lowercase UUID ({type(listed_id).__name__})"
        )
    assert [e["EventId"] for e in head["AuthEvents"]] == [middle], (
        f"the first one-event page held {len(head['AuthEvents'])} event(s), not the newest sign-in"
    )
    token = head.get("NextToken")
    assert isinstance(token, str) and token and not any(c.isspace() for c in token), (
        f"the first page of a two-event history carried NextToken {token!r}"
    )

    newest = sign_in()
    assert newest not in (oldest, middle), "the third sign-in reused an earlier event id"
    events = history_holding(3)
    order = [e["EventId"] for e in events]
    assert order == [newest, middle, oldest], (
        f"the history after a third sign-in listed {len(order)} events, newest first matching "
        f"{[a == b for a, b in zip(order, [newest, middle, oldest])]!r}"
    )
    stamps = [e["CreationDate"] for e in events]
    assert stamps == sorted(stamps, reverse=True), f"CreationDate is not newest first: {stamps!r}"

    # The token issued before the third sign-in still leads past the event its page returned.
    onward = listed(MaxResults=1, NextToken=token)
    walked = [e["EventId"] for e in onward["AuthEvents"]]
    assert walked == [oldest], (
        f"the earlier NextToken listed positions "
        f"{[order.index(e) if e in order else -1 for e in walked]!r}, expected only the oldest"
    )
    assert "NextToken" not in onward, "the page holding the oldest event still offered a NextToken"

    drop_user()
    deadline = time.monotonic() + wait_s
    while True:
        try:
            idp.admin_get_user(UserPoolId=pool_id, Username=name)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            break
        assert time.monotonic() < deadline, "the deleted user was still readable"
        time.sleep(2)
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"reading the deleted user was answered {gone!r}"
    )

    refused = _refusal(lambda: listed(MaxResults=1, NextToken=token))
    assert refused == ("UserNotFoundException", "User does not exist."), (
        f"the NextToken of a deleted user was answered {refused!r}"
    )

    make_user()
    ctx.on_cleanup(_teardown(drop_user, "UserNotFoundException", "ResourceNotFoundException"))

    reused = listed(MaxResults=1, NextToken=token)
    assert reused["AuthEvents"] == [], (
        f"a new user of the same name paged {len(reused['AuthEvents'])} event(s) of the deleted one"
    )
    assert "NextToken" not in reused, "the new user's page offered a NextToken into old events"

    fresh = listed()
    assert fresh["AuthEvents"] == [], (
        f"a new user of the same name lists {len(fresh['AuthEvents'])} inherited event(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
