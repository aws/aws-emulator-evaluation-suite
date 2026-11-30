"""get-client-token-secret-outside-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-client-token-secret-outside-length-bounds-rejected"
GROUP = "machine-to-machine"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted; response keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetClientToken refuses a 65-character secret as malformed, judges wrong secrets of 23, 24
    and 64 characters on their value, and issues a token for the client's real secret.
    """
    idp = ctx.client("cognito-idp")
    # The SDK refuses a 23-character secret locally; this client lets AWS answer it.
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-m2m-secret"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    audience = "inventory-api"
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=audience,
        Name="Inventory",
        Scopes=[{"ScopeName": "stock.read", "ScopeDescription": "Read stock levels"}],
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="stock-sync-daemon",
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
        AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthScopes=[f"{audience}/stock.read"],
    )["UserPoolClient"]
    app_id, real_secret = app["ClientId"], app["ClientSecret"]

    length_rule = (
        "1 validation error detected: Value at 'secret' failed to satisfy constraint: "
        "Member must have length {} {}"
    )
    # AWS does not apply the 24-character minimum: a short secret is judged as a wrong one.
    short = _refusal(lambda: raw.get_client_token(ClientId=app_id, Secret="s" * 23))
    assert short == ("NotAuthorizedException", "Invalid client or secret"), (
        f"a 23-character secret was refused with {short!r}"
    )
    long = _refusal(lambda: idp.get_client_token(ClientId=app_id, Secret="s" * 65))
    assert long == (
        "InvalidParameterException", length_rule.format("less than or equal to", 64)
    ), f"a 65-character secret was refused with {long!r}"

    # At each bound the length is legal, so the secret is judged on its value instead.
    for size in (24, 64):
        wrong = _refusal(lambda n=size: idp.get_client_token(ClientId=app_id, Secret="s" * n))
        assert wrong == (
            "NotAuthorizedException", "Invalid client or secret"
        ), f"a wrong {size}-character secret was refused with {wrong!r}"

    issued = idp.get_client_token(ClientId=app_id, Secret=real_secret)
    result = issued["ClientAuthenticationResult"]
    assert result["TokenType"] == "Bearer" and result["AccessToken"].count(".") == 2, (
        f"the real secret produced token type {result['TokenType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
