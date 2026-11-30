"""auth-event-feedback-dotted-event-id-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auth-event-feedback-dotted-event-id-rejected"
GROUP = "auth-events"
SERVICES = ["cognito-idp"]

_EVENT_ID_PATTERN = r"[\w+-]+"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _events(idp, pool_id: str, username: str) -> list:
    events, token = [], None
    while True:
        kw = {"UserPoolId": pool_id, "Username": username, "MaxResults": 20}
        if token:
            kw["NextToken"] = token
        page = idp.admin_list_user_auth_events(**kw)
        events.extend(page.get("AuthEvents", []))
        token = page.get("NextToken")
        if not token:
            return events


def _time_left(ctx, default: float = 180.0) -> float:
    """Seconds the check has left, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _poll(ctx, read, done, what: str):
    """Re-read until ``done(value)``; the wait is bounded by the check's remaining time."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: never observed; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Feedback naming a real sign-in event with its hyphens turned into dots is refused on the
    EventId pattern and marks nothing; the event's own id then takes the same feedback.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminUpdateAuthEventFeedback.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-fbpool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": "behavioral-check"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-cip-fbapp-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-behav-cip-fbuser-")
    password = f"Qz7!{secrets.token_hex(10)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert "AuthenticationResult" in signed_in, (
        f"sign-in with the user's own password did not authenticate; keys {sorted(signed_in)!r}")

    events = _poll(ctx, lambda: _events(idp, pool_id, username), lambda ev: len(ev) == 1,
                   "the sign-in's auth event")
    event_id = events[0]["EventId"]
    assert "-" in event_id, f"event id {event_id!r} carries no hyphen to replace"
    assert "EventFeedback" not in events[0], (
        f"a fresh sign-in event already carries feedback: {events[0]['EventFeedback']!r}")

    dotted = event_id.replace("-", ".")
    code, message = _refusal(lambda: idp.admin_update_auth_event_feedback(
        UserPoolId=pool_id, Username=username, EventId=dotted, FeedbackValue="Invalid"))
    head = "1 validation error detected: Value '"
    tail = ("' at 'eventId' failed to satisfy constraint: Member must satisfy regular expression "
            f"pattern: {_EVENT_ID_PATTERN}")
    assert code == "InvalidParameterException", (
        f"feedback on a dotted event id answered {code!r} ({message!r}), "
        f"expected InvalidParameterException")
    assert message.startswith(head) and message.endswith(tail), (
        f"refusal message {message!r}, expected {head!r} + the sent event id + {tail!r}")

    after_refusal = _events(idp, pool_id, username)
    assert [e["EventId"] for e in after_refusal] == [event_id], (
        f"events after the refusal: {[e['EventId'] for e in after_refusal]!r}")
    assert "EventFeedback" not in after_refusal[0], (
        f"the refused feedback marked the event: {after_refusal[0]['EventFeedback']!r}")

    idp.admin_update_auth_event_feedback(
        UserPoolId=pool_id, Username=username, EventId=event_id, FeedbackValue="Invalid")
    marked = _poll(
        ctx, lambda: _events(idp, pool_id, username),
        lambda ev: len(ev) == 1 and "EventFeedback" in ev[0],
        "feedback on the sign-in event")
    feedback = marked[0]["EventFeedback"]
    assert feedback.get("FeedbackValue") == "Invalid", (
        f"stored feedback value {feedback.get('FeedbackValue')!r}, expected 'Invalid'")
    assert feedback.get("Provider") == "Admin", (
        f"stored feedback provider {feedback.get('Provider')!r}, expected 'Admin'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
