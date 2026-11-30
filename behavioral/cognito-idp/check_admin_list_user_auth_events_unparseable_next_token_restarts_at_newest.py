"""admin-list-user-auth-events-unparseable-next-token-restarts-at-newest."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-user-auth-events-unparseable-next-token-restarts-at-newest"
GROUP = "auth-event-history"
SERVICES = ["cognito-idp"]

_SECRET = "Tk5#mWr9!Jcs"
# Matches the documented [\S]+ pattern but has none of the event-id#timestamp form issued tokens use.
_UNISSUED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminListUserAuthEvents reads a NextToken it never issued and cannot parse as the start of
    the history: it returns the newest event and a token that leads on to the next one.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminListUserAuthEvents.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authtoken-pool-"),
        UserPoolTier="PLUS",
        UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-authtoken-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-authtoken-user-")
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
    assert len(ids) == 2, f"two sign-ins listed {len(ids)} events"

    def page(token=None):
        extra = {"NextToken": token} if token else {}
        return idp.admin_list_user_auth_events(
            UserPoolId=pool_id, Username=user, MaxResults=1, **extra
        )

    head = page()
    issued = head.get("NextToken")
    assert issued, "a one-event page of a two-event history carried no NextToken"
    assert issued != _UNISSUED, "the service issued the very token used as the unissued one"
    assert [e["EventId"] for e in head["AuthEvents"]] == ids[:1], "page one is not the newest event"
    assert [e["EventId"] for e in page(issued)["AuthEvents"]] == ids[1:], (
        "the issued NextToken did not lead to the older event"
    )

    restarted = page(_UNISSUED)
    assert [e["EventId"] for e in restarted["AuthEvents"]] == ids[:1], (
        f"an unissued NextToken listed positions "
        f"{[ids.index(e['EventId']) if e['EventId'] in ids else -1 for e in restarted['AuthEvents']]!r}"
        ", expected only the newest event"
    )
    onward = restarted.get("NextToken")
    assert onward, "the page read for an unissued NextToken carried no NextToken"
    following = page(onward)
    assert [e["EventId"] for e in following["AuthEvents"]] == ids[1:], (
        "the token from the restarted page did not lead to the older event"
    )
    assert "NextToken" not in following, "the last page of a two-event history offered a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
