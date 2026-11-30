"""admin-update-auth-event-feedback-unknown-user-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-auth-event-feedback-unknown-user-rejected"
GROUP = "rejection"
SERVICES = ["cognito-idp"]

_SECRET = "Fb-Event7!Quartz"
_USER_GONE = ("UserNotFoundException", "User does not exist.")
_NO_SUCH_SIGN_IN = ("NotAuthorizedException", "Incorrect username or password.")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop(fn, *gone: str):
    """Teardown running ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _wait_for(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _events(cog, pool_id: str, user: str) -> list:
    return cog.admin_list_user_auth_events(UserPoolId=pool_id, Username=user, MaxResults=10)[
        "AuthEvents"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Feedback on a real sign-in event naming a user the pool never had, or one since deleted, is
    refused as NotAuthorizedException and stores nothing; the event's own user can rate it.
    """
    cog = ctx.client("cognito-idp")
    budget = max(30.0, min(120.0, _time_left(ctx) - 60.0))

    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fbk-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-fbk-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("sim2real-fbk-member-")
    cog.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(lambda: cog.admin_delete_user(UserPoolId=pool_id, Username=member),
                         "UserNotFoundException", "ResourceNotFoundException"))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=_SECRET,
                                Permanent=True)
    signed_in = cog.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": _SECRET},
    )
    assert "AccessToken" in signed_in.get("AuthenticationResult", {}), (
        f"sign-in did not issue tokens: {sorted(signed_in)!r}"
    )

    events = _wait_for(lambda: _events(cog, pool_id, member), bool, budget,
                       "the sign-in event appearing in the user's auth events")
    event_id = events[0]["EventId"]

    stranger = ctx.unique_name("sim2real-fbk-stranger-")
    got = _refusal(lambda: cog.admin_update_auth_event_feedback(
        UserPoolId=pool_id, Username=stranger, EventId=event_id, FeedbackValue="Invalid"))
    assert got == _NO_SUCH_SIGN_IN, f"feedback naming a user the pool never had answered {got!r}"

    unrated = next(e for e in _events(cog, pool_id, member) if e["EventId"] == event_id)
    assert "EventFeedback" not in unrated, (
        f"the refused feedback was stored on the event anyway: {unrated.get('EventFeedback')!r}"
    )

    cog.admin_update_auth_event_feedback(
        UserPoolId=pool_id, Username=member, EventId=event_id, FeedbackValue="Invalid")

    def rated():
        for e in _events(cog, pool_id, member):
            if e["EventId"] == event_id:
                return e.get("EventFeedback", {}).get("FeedbackValue")
        return None

    value = _wait_for(rated, lambda v: v is not None, budget, "the feedback being stored")
    assert value == "Invalid", f"the event's stored feedback is {value!r}, expected 'Invalid'"

    cog.admin_delete_user(UserPoolId=pool_id, Username=member)
    got = _refusal(lambda: cog.admin_update_auth_event_feedback(
        UserPoolId=pool_id, Username=member, EventId=event_id, FeedbackValue="Valid"))
    assert got == _NO_SUCH_SIGN_IN, f"feedback naming the deleted user answered {got!r}"
    got = _refusal(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=member))
    assert got == _USER_GONE, f"reading the deleted user answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
