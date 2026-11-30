"""admin-list-user-auth-events-pages-one-event-at-a-time."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-auth-events-pages-one-event-at-a-time"
GROUP = "auth-event-history"
SERVICES = ["cognito-idp"]

_SECRET = "Pg7!wQz4#Lmx"
_SIGN_INS = 3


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


def _history(idp, pool_id, user):
    """The user's whole event history in one unpaged read."""
    return idp.admin_list_user_auth_events(UserPoolId=pool_id, Username=user, MaxResults=60)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Walking AdminListUserAuthEvents one event per page by NextToken yields exactly the unpaged
    history, in its order, with no event repeated or lost, and the last page carries no NextToken.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminListUserAuthEvents.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authpage-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-authpage-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-authpage-user-")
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

    assert _history(idp, pool_id, user)["AuthEvents"] == [], "a new user already has auth events"

    for _ in range(_SIGN_INS):
        signed = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=app_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
        )
        assert "AuthenticationResult" in signed, f"sign-in did not complete: {sorted(signed)!r}"

    # Events are recorded asynchronously; read until every sign-in is listed.
    left = ctx.time_left()
    budget = 120.0 if left is None else min(120.0, max(10.0, left - 60))
    deadline = time.monotonic() + budget
    full = _history(idp, pool_id, user)
    while len(full["AuthEvents"]) < _SIGN_INS:
        assert time.monotonic() < deadline, (
            f"only {len(full['AuthEvents'])} of {_SIGN_INS} sign-ins were listed before the wait ended"
        )
        time.sleep(2)
        full = _history(idp, pool_id, user)
    whole = [e["EventId"] for e in full["AuthEvents"]]
    assert len(whole) == _SIGN_INS, f"{_SIGN_INS} sign-ins listed {len(whole)} events"
    assert "NextToken" not in full, "the unpaged read of the whole history still offered a NextToken"
    assert {e["EventType"] for e in full["AuthEvents"]} == {"SignIn"}, (
        f"event types were {[e['EventType'] for e in full['AuthEvents']]!r}, expected only SignIn"
    )

    walked: list[str] = []
    request = {"UserPoolId": pool_id, "Username": user, "MaxResults": 1}
    pages = 0
    while True:
        pages += 1
        assert pages <= _SIGN_INS + 2, f"paging did not end after {pages - 1} pages: {walked!r}"
        page = idp.admin_list_user_auth_events(**request)
        assert len(page["AuthEvents"]) <= 1, (
            f"MaxResults=1 returned {len(page['AuthEvents'])} events on page {pages}"
        )
        walked.extend(e["EventId"] for e in page["AuthEvents"])
        token = page.get("NextToken")
        if not token:
            break
        request["NextToken"] = token

    assert len(walked) == len(set(walked)), f"an event repeated across pages: {walked!r}"
    assert walked == whole, (
        f"pages one at a time listed {len(walked)} events in a different order or set than the "
        f"unpaged read's {len(whole)}: matching positions "
        f"{[a == b for a, b in zip(walked, whole)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
