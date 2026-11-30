"""user-pool-domain-with-a-reserved-word-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "user-pool-domain-with-a-reserved-word-rejected"
GROUP = "hosted-domain-validation"
SERVICES = ["cognito-idp"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A hosted-UI domain prefix containing a reserved word (aws, amazon, cognito) is refused with
    InvalidParameterException and the pool keeps no domain; a clean prefix is accepted and the
    pool then reports it."""
    tok = ctx.unique_name("sim2real-cg-")
    idp = ctx.client("cognito-idp")
    pool_id = _pool(ctx, tok)
    for word in ("aws", "amazon", "cognito"):
        code, message = _error(lambda w=word: idp.create_user_pool_domain(
            Domain=f"{tok}-{w}-auth", UserPoolId=pool_id))
        expected_message = f"Domain cannot contain reserved word: {word}"
        assert (code, message) == ("InvalidParameterException", expected_message), (
            f"a prefix containing {word!r}: expected InvalidParameterException "
            f"{expected_message!r}, got {code!r}: {message!r}"
        )
    assert "Domain" not in idp.describe_user_pool(UserPoolId=pool_id)["UserPool"], (
        "the refused domain creates must leave the pool with no Domain"
    )
    domain = f"{tok}-auth"
    idp.create_user_pool_domain(Domain=domain, UserPoolId=pool_id)
    ctx.on_cleanup(lambda: idp.delete_user_pool_domain(Domain=domain, UserPoolId=pool_id))
    desc = idp.describe_user_pool_domain(Domain=domain)["DomainDescription"]
    assert (desc.get("UserPoolId"), desc.get("Domain")) == (pool_id, domain), (
        f"the clean prefix should bind to the pool, DescribeUserPoolDomain reads {desc!r}"
    )
    assert idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("Domain") == domain, (
        "DescribeUserPool should report the hosted domain once it exists"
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
