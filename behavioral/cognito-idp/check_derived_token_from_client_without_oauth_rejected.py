"""derived-token-from-client-without-oauth-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'derived-token-from-client-without-oauth-rejected'
GROUP = 'token-exchange'
SERVICES = ['cognito-idp']

_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_TOKEN_EXCHANGE_IMPERSONATION"]


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so that only the resource's own not-found codes are swallowed."""

    def _undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the exchange was accepted, expected a refusal: {sorted(answer)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An app client holding the impersonation flow but with OAuth disabled cannot exchange a token;
    enabling OAuth on the same client makes the identical exchange succeed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-token-exchange.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-txoauth"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} lacks the Region prefix"

    app_name = ctx.unique_name("sim2real-txoauth-app")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=app_name, GenerateSecret=False, ExplicitAuthFlows=_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert client_id.isalnum() and len(client_id) == 26, f"app client id is {len(client_id)} chars"

    user = ctx.unique_name("txoauth").lower()
    secret_word = "Ex-Chg7oken#" + user[-6:]
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user), "UserNotFoundException"
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret_word, Permanent=True)
    subject = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret_word},
    )["AuthenticationResult"]["AccessToken"]

    def exchange():
        return idp.get_derived_token(ClientId=client_id, SubjectToken=subject, SubjectTokenType="ACCESS_TOKEN")

    got = _refusal(exchange)
    assert got == ("NotAuthorizedException", "Client is not enabled for the requested flow"), (
        f"an exchange from a client with OAuth disabled answered {got!r}"
    )

    idp.update_user_pool_client(
        UserPoolId=pool_id,
        ClientId=client_id,
        ClientName=app_name,
        ExplicitAuthFlows=_FLOWS,
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", "aws.cognito.signin.user.admin"],
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )
    now = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert now.get("AllowedOAuthFlowsUserPoolClient") is True, (
        f"OAuth flag after the update reads {now.get('AllowedOAuthFlowsUserPoolClient')!r}"
    )
    assert "ALLOW_TOKEN_EXCHANGE_IMPERSONATION" in now["ExplicitAuthFlows"], (
        f"the update dropped the exchange flow: {now['ExplicitAuthFlows']!r}"
    )

    issued = exchange()
    assert issued["IssuedTokenType"] == "ACCESS_TOKEN", f"IssuedTokenType was {issued['IssuedTokenType']!r}"
    me = idp.get_user(AccessToken=issued["IssuedToken"])
    assert me["Username"] == user, f"the token issued after enabling OAuth resolved {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
