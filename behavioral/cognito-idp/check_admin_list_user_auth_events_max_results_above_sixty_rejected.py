"""admin-list-user-auth-events-max-results-above-sixty-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-auth-events-max-results-above-sixty-rejected"
GROUP = "auth-event-history"
SERVICES = ["cognito-idp"]

_SECRET = "Rb4%nGx7!Wqe"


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
    """AdminListUserAuthEvents lists a signed-in user's event at MaxResults=60, its documented
    maximum, and refuses MaxResults=61 with InvalidParameterException for the same user.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminListUserAuthEvents.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authmax-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-authmax-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-authmax-user-")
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

    idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]

    def listed(limit: int):
        return idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user, MaxResults=limit)

    # Events are recorded asynchronously; read at the maximum until the sign-in is listed.
    left = ctx.time_left()
    budget = 120.0 if left is None else min(120.0, max(10.0, left - 60))
    deadline = time.monotonic() + budget
    at_max = listed(60)["AuthEvents"]
    while not at_max:
        assert time.monotonic() < deadline, "the sign-in was never listed at MaxResults=60"
        time.sleep(2)
        at_max = listed(60)["AuthEvents"]
    assert [e["EventType"] for e in at_max] == ["SignIn"], (
        f"MaxResults=60 listed {[e['EventType'] for e in at_max]!r}, expected one SignIn"
    )

    got = _refusal(lambda: listed(61))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value '61' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 60",
    ), f"MaxResults=61 was answered {got!r}"

    again = listed(60)["AuthEvents"]
    assert [e["EventId"] for e in again] == [e["EventId"] for e in at_max], (
        "after the refusal, MaxResults=60 no longer listed the same event"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
