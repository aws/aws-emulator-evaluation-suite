"""user-pool-client-http-callback-url-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "user-pool-client-http-callback-url-rejected"
GROUP = "callback-url-validation"
SERVICES = ["cognito-idp"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A callback on plain http:// to a non-localhost host is refused with
    InvalidParameterException and leaves the stored callback unchanged; the https:// form of the
    same URL is accepted."""
    tok = ctx.unique_name("sim2real-cg-")
    idp = ctx.client("cognito-idp")
    pool_id = _pool(ctx, tok)
    cid = _oauth_client(ctx, pool_id, tok, "https://alb.example.com/_dashboards/app/home")["ClientId"]

    def update(url):
        return idp.update_user_pool_client(
            UserPoolId=pool_id, ClientId=cid, AllowedOAuthFlowsUserPoolClient=True,
            AllowedOAuthFlows=["code", "implicit"], AllowedOAuthScopes=["email", "openid", "profile"],
            SupportedIdentityProviders=["COGNITO"], CallbackURLs=[url])

    bad_callback = "http://vpc-endpoint.example.com/_dashboards/app/home"
    code, message = _error(lambda: update(bad_callback))
    expected_message = f"{bad_callback} cannot use the HTTP protocol."
    assert (code, message) == ("InvalidParameterException", expected_message), (
        f"expected InvalidParameterException {expected_message!r}, got {code!r}: {message!r}"
    )
    stored = _describe_client(ctx, pool_id, cid)["CallbackURLs"]
    assert stored == ["https://alb.example.com/_dashboards/app/home"], (
        f"the refused update must not change the stored callback, it reads {stored!r}"
    )
    update("https://vpc-endpoint.example.com/_dashboards/app/home")
    stored = _describe_client(ctx, pool_id, cid)["CallbackURLs"]
    assert stored == ["https://vpc-endpoint.example.com/_dashboards/app/home"], (
        f"the https form of the same URL should be accepted and stored, the client reads {stored!r}"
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
