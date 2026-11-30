"""refresh-through-a-deleted-app-client-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-through-a-deleted-app-client-rejected"
GROUP = "token-refresh"
SERVICES = ["cognito-idp"]

_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(answer)!r}")


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A refresh token stops working once the app client that issued it is deleted: the
    exchange answers ResourceNotFoundException naming the client, while a sibling client's
    refresh token in the same pool keeps issuing tokens.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rfclient-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    doomed = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="web-retired", ExplicitAuthFlows=_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed),
            "ResourceNotFoundException",
        )
    )
    kept = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="web-current", ExplicitAuthFlows=_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=kept),
            "ResourceNotFoundException",
        )
    )

    username, password = "mary.major", "Refresh-Pass-42x"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    doomed_refresh = _sign_in(idp, pool_id, doomed, username, password)["RefreshToken"]
    kept_refresh = _sign_in(idp, pool_id, kept, username, password)["RefreshToken"]

    # positive control: the token exchanges while its client exists, and the access token works
    before = idp.get_tokens_from_refresh_token(RefreshToken=doomed_refresh, ClientId=doomed)
    fresh = before["AuthenticationResult"]["AccessToken"]
    who = idp.get_user(AccessToken=fresh)["Username"]
    assert who == username, f"the refreshed access token resolved to {who!r}, not {username!r}"

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed)
    gone = _refusal(lambda: idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=doomed))
    assert gone[0] == "ResourceNotFoundException", (
        f"describing the deleted client answered {gone!r}, expected ResourceNotFoundException"
    )

    refused = _refusal(
        lambda: idp.get_tokens_from_refresh_token(RefreshToken=doomed_refresh, ClientId=doomed)
    )
    expected = ("ResourceNotFoundException", f"User pool client {doomed} does not exist.")
    assert refused == expected, (
        f"refreshing through the deleted client answered {refused!r}, expected {expected!r}"
    )

    # the refusal is scoped to the deleted client: the sibling's token still exchanges
    after = idp.get_tokens_from_refresh_token(RefreshToken=kept_refresh, ClientId=kept)
    sibling = idp.get_user(AccessToken=after["AuthenticationResult"]["AccessToken"])["Username"]
    assert sibling == username, (
        f"the sibling client's refreshed token resolved to {sibling!r}, not {username!r}"
    )
    listed = set()
    for page in idp.get_paginator("list_user_pool_clients").paginate(
        UserPoolId=pool_id, MaxResults=60
    ):
        listed.update(c["ClientId"] for c in page["UserPoolClients"])
    assert listed == {kept}, f"the pool lists {len(listed)} client(s); expected only the sibling"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
