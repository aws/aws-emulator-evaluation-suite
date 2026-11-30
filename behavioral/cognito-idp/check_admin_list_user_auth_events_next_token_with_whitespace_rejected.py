"""admin-list-user-auth-events-next-token-with-whitespace-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-auth-events-next-token-with-whitespace-rejected"
GROUP = "auth-event-history"
SERVICES = ["cognito-idp"]

_SECRET = "Hv6@sKp2!Ydn"
_SPACED_TOKEN = "abc def"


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the call was expected to be refused but listed {len(result.get('AuthEvents', []))} events"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminListUserAuthEvents refuses a NextToken holding a space, outside its [\\S]+ pattern, with
    InvalidParameterException, while the token it issued reads the next page before and after.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminListUserAuthEvents.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authspace-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-authspace-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-authspace-user-")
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

    for _ in range(2):
        idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=app_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
        )["AuthenticationResult"]

    # Events are recorded asynchronously; read until both sign-ins are listed.
    left = ctx.time_left()
    budget = 120.0 if left is None else min(120.0, max(10.0, left - 60))
    deadline = time.monotonic() + budget
    whole = idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user)["AuthEvents"]
    while len(whole) < 2:
        assert time.monotonic() < deadline, f"only {len(whole)} of 2 sign-ins were listed"
        time.sleep(2)
        whole = idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user)["AuthEvents"]
    ids = [e["EventId"] for e in whole]

    def after(token: str):
        return idp.admin_list_user_auth_events(
            UserPoolId=pool_id, Username=user, MaxResults=1, NextToken=token
        )

    issued = idp.admin_list_user_auth_events(
        UserPoolId=pool_id, Username=user, MaxResults=1
    ).get("NextToken")
    assert issued, "a one-event page of a two-event history carried no NextToken"
    assert [e["EventId"] for e in after(issued)["AuthEvents"]] == ids[1:2], (
        "the issued NextToken did not return the older event"
    )

    got = _refusal(lambda: after(_SPACED_TOKEN))
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{_SPACED_TOKEN}' at 'nextToken' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\S]+",
    ), f"a NextToken holding a space was answered {got!r}"

    assert [e["EventId"] for e in after(issued)["AuthEvents"]] == ids[1:2], (
        "after the refusal, the issued NextToken no longer returned the older event"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
