"""user-pool-client-oauth-flows-without-scopes-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "user-pool-client-oauth-flows-without-scopes-rejected"
GROUP = "oauth-flow-validation"
SERVICES = ["cognito-idp"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Creating an OAuth-enabled client with grants and a callback but no scopes is refused with
    InvalidParameterException and creates nothing; adding the scopes the dashboards client uses
    creates it."""
    tok = ctx.unique_name("sim2real-cg-")
    idp = ctx.client("cognito-idp")
    pool_id = _pool(ctx, tok)
    code, message = _error(lambda: idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=tok, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code", "implicit"], SupportedIdentityProviders=["COGNITO"],
        CallbackURLs=["https://alb.example.com/_dashboards/app/home"]))
    expected_message = (
        "AllowedOAuthFlows and AllowedOAuthScopes are required if user pool client is "
        "allowed to use OAuth flows."
    )
    assert (code, message) == ("InvalidParameterException", expected_message), (
        f"expected InvalidParameterException {expected_message!r}, got {code!r}: {message!r}"
    )
    listed = idp.list_user_pool_clients(UserPoolId=pool_id, MaxResults=10)["UserPoolClients"]
    assert listed == [], f"the refused create must leave no client, the pool lists {listed!r}"
    made = _oauth_client(ctx, pool_id, tok, "https://alb.example.com/_dashboards/app/home")
    stored = _oauth(_describe_client(ctx, pool_id, made["ClientId"]))
    assert stored == (["code", "implicit"], ["email", "openid", "profile"], True, ["COGNITO"],
                      ["https://alb.example.com/_dashboards/app/home"]), (
        f"an independent describe of the scoped create should reflect its config, got {stored!r}"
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
    """A bare user pool, its delete registered at once."""
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(PoolName=tok, UserPoolTags={"sim2real": "api-and-observability"})
    pool_id = pool["UserPool"]["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    return pool_id


def _oauth_client(ctx, pool_id: str, tok: str, callback: str) -> dict:
    """The dashboards client the stack declares: code + implicit grant, the three
    scopes, the Cognito provider, a 30-day refresh token."""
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
