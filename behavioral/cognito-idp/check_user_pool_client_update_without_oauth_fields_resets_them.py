"""user-pool-client-update-without-oauth-fields-resets-them."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "user-pool-client-update-without-oauth-fields-resets-them"
GROUP = "update-replaces-omitted-fields"
SERVICES = ["cognito-idp"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateUserPoolClient REPLACES the client: an update naming only CallbackURLs disables OAuth and
    drops the flows, scopes and identity providers, while the preserving update keeps all of them."""
    tok = ctx.unique_name("sim2real-cg-")
    idp = ctx.client("cognito-idp")
    pool_id = _pool(ctx, tok)
    client = _oauth_client(ctx, pool_id, tok, "https://alb.example.com/_dashboards/app/home")
    cid = client["ClientId"]
    before = _oauth(_describe_client(ctx, pool_id, cid))
    assert before == (["code", "implicit"], ["email", "openid", "profile"], True, ["COGNITO"],
                      ["https://alb.example.com/_dashboards/app/home"]), (
        f"the created client reads {before!r}"
    )

    # The preserving update re-sends every OAuth field.
    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=cid, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code", "implicit"], AllowedOAuthScopes=["email", "openid", "profile"],
        SupportedIdentityProviders=["COGNITO"], RefreshTokenValidity=30,
        CallbackURLs=["https://vpc-endpoint.example.com/_dashboards/app/home"])
    kept = _oauth(_describe_client(ctx, pool_id, cid))
    assert kept == (["code", "implicit"], ["email", "openid", "profile"], True, ["COGNITO"],
                    ["https://vpc-endpoint.example.com/_dashboards/app/home"]), (
        f"the preserving update should change only the callback, the client reads {kept!r}"
    )

    # The naive update: only the callback.
    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=cid,
                                CallbackURLs=["https://other.example.com/x"])
    after = _describe_client(ctx, pool_id, cid)
    assert after["CallbackURLs"] == ["https://other.example.com/x"], (
        f"the sent callback should be stored, got {after.get('CallbackURLs')!r}"
    )
    assert after.get("AllowedOAuthFlowsUserPoolClient") is False, (
        f"an update omitting AllowedOAuthFlowsUserPoolClient resets it to false, got "
        f"{after.get('AllowedOAuthFlowsUserPoolClient')!r}"
    )
    dropped = {k: after[k] for k in ("AllowedOAuthFlows", "AllowedOAuthScopes",
                                     "SupportedIdentityProviders") if k in after}
    assert dropped == {}, (
        f"fields the update omitted must be ABSENT from the stored client, still present: {dropped!r}"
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
