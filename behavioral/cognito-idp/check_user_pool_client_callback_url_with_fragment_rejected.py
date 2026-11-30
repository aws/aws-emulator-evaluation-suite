"""user-pool-client-callback-url-with-fragment-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "user-pool-client-callback-url-with-fragment-rejected"
GROUP = "callback-url-validation"
SERVICES = ["cognito-idp"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A callback URL carrying a #fragment is refused at create with InvalidParameterException and
    no client is created; the same URL without the fragment creates the client."""
    tok = ctx.unique_name("sim2real-cg-")
    idp = ctx.client("cognito-idp")
    pool_id = _pool(ctx, tok)
    bad_callback = "https://alb.example.com/_dashboards/app/home#login"
    code, message = _error(lambda: _oauth_client(ctx, pool_id, tok, bad_callback))
    expected_message = f"{bad_callback} cannot use fragment"
    assert (code, message) == ("InvalidParameterException", expected_message), (
        f"expected InvalidParameterException {expected_message!r}, got {code!r}: {message!r}"
    )
    listed = idp.list_user_pool_clients(UserPoolId=pool_id, MaxResults=10)["UserPoolClients"]
    assert listed == [], f"the refused create must leave no client, the pool lists {listed!r}"
    made = _oauth_client(ctx, pool_id, tok, "https://alb.example.com/_dashboards/app/home")
    listed = [c["ClientId"] for c in idp.list_user_pool_clients(
        UserPoolId=pool_id, MaxResults=10)["UserPoolClients"]]
    assert listed == [made["ClientId"]], (
        f"the fragment-free create should leave exactly its client, the pool lists {listed!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a loud failure if the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be REFUSED but it succeeded: {result!r}")


def _pool(ctx, tok: str) -> str:
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(PoolName=tok, UserPoolTags={"sim2real": "api-and-observability"})
    pool_id = pool["UserPool"]["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    return pool_id


def _oauth_client(ctx, pool_id: str, tok: str, callback: str) -> dict:
    """An OAuth client with code + implicit grants, three scopes, the Cognito provider and a
    30-day refresh token."""
    return ctx.client("cognito-idp").create_user_pool_client(
        UserPoolId=pool_id, ClientName=tok, GenerateSecret=False,
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code", "implicit"],
        AllowedOAuthScopes=["email", "openid", "profile"], CallbackURLs=[callback],
        SupportedIdentityProviders=["COGNITO"], RefreshTokenValidity=30)["UserPoolClient"]


def _describe_client(ctx, pool_id: str, client_id: str) -> dict:
    return ctx.client("cognito-idp").describe_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]


def _oauth(client: dict) -> tuple:
    return (sorted(client.get("AllowedOAuthFlows") or []), sorted(client.get("AllowedOAuthScopes") or []),
            client.get("AllowedOAuthFlowsUserPoolClient"), client.get("SupportedIdentityProviders"),
            client.get("CallbackURLs"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
