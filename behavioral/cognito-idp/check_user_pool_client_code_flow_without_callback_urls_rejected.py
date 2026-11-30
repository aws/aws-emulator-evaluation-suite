"""user-pool-client-code-flow-without-callback-urls-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "user-pool-client-code-flow-without-callback-urls-rejected"
GROUP = "oauth-flow-validation"
SERVICES = ["cognito-idp"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Clearing the callback list of a client that keeps the code and implicit grants is refused
    with InvalidOAuthFlowException, and the stored callback survives; disabling the grants in the
    same update is accepted."""
    tok = ctx.unique_name("sim2real-cg-")
    idp = ctx.client("cognito-idp")
    pool_id = _pool(ctx, tok)
    cid = _oauth_client(ctx, pool_id, tok, "https://alb.example.com/_dashboards/app/home")["ClientId"]
    code, message = _error(lambda: idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=cid, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code", "implicit"], AllowedOAuthScopes=["email", "openid", "profile"],
        SupportedIdentityProviders=["COGNITO"], CallbackURLs=[]))
    expected_message = "CallbackUrls can not be empty when code flow or implicit flow is selected"
    assert (code, message) == ("InvalidOAuthFlowException", expected_message), (
        f"expected InvalidOAuthFlowException {expected_message!r}, got {code!r}: {message!r}"
    )
    stored = _oauth(_describe_client(ctx, pool_id, cid))
    assert stored == (["code", "implicit"], ["email", "openid", "profile"], True, ["COGNITO"],
                      ["https://alb.example.com/_dashboards/app/home"]), (
        f"the refused update must leave the client as created, it reads {stored!r}"
    )
    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=cid,
                                AllowedOAuthFlowsUserPoolClient=False, CallbackURLs=[])
    after = _describe_client(ctx, pool_id, cid)
    assert (after.get("AllowedOAuthFlowsUserPoolClient"), after.get("CallbackURLs", [])) == (False, []), (
        f"with the grants disabled an empty callback list is accepted, the client reads {after!r}"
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
