"""get-client-token-malformed-scope-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-client-token-malformed-scope-rejected"
GROUP = "input-validation"
SERVICES = ["cognito-idp"]

_SERVER = "inventory"
_GRANTED = f"{_SERVER}/items.read"
# A space (0x20) is outside the scope character set.
_MALFORMED = f"{_SERVER}/items read"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetClientToken refuses a requested scope containing a space with InvalidParameterException
    and issues no token; the same client asking for its granted scope gets a token carrying it.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ctscope-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=_SERVER, Name="Inventory",
        Scopes=[{"ScopeName": "items.read", "ScopeDescription": "Read items"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=_SERVER),
        "ResourceNotFoundException",
    ))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="inventory-worker", GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[_GRANTED],
        AllowedOAuthFlowsUserPoolClient=True, SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    client_id, secret = app["ClientId"], app["ClientSecret"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    try:
        issued = idp.get_client_token(ClientId=client_id, Secret=secret, Scopes=[_MALFORMED])
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(
            f"a scope with a space was accepted and issued {sorted(issued['ClientAuthenticationResult'])!r}"
        )
    assert code == "InvalidParameterException", f"a scope with a space gave {code!r}"
    # A list member's refusal names every constraint the member carries, not only the one broken.
    expected = (
        f"1 validation error detected: Value '[{_MALFORMED}]' at 'scopes' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or equal "
        "to 256, Member must have length greater than or equal to 1, Member must satisfy "
        r"regular expression pattern: [\x21\x23-\x5B\x5D-\x7E]+]"
    )
    assert message == expected, f"a scope with a space gave message {message!r}"

    token = idp.get_client_token(ClientId=client_id, Secret=secret, Scopes=[_GRANTED])
    result = token["ClientAuthenticationResult"]
    assert result["TokenType"] == "Bearer", f"the issued token type was {result['TokenType']!r}"
    claims = _claims(result["AccessToken"])
    assert claims.get("token_use") == "access", f"token_use was {claims.get('token_use')!r}"
    assert claims.get("scope") == _GRANTED, f"the token's scope claim was {claims.get('scope')!r}"
    assert claims.get("client_id") == client_id, "the token names a different client"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
