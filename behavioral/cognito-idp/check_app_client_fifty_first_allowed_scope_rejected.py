"""app-client-fifty-first-allowed-scope-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "app-client-fifty-first-allowed-scope-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _code_and_message(call):
    """The error ``call`` raises as ``(code, message)``; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {sorted(reply)!r}")


def _jwt_body(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An app client may be allowed at most 50 OAuth scopes: with 50 a client token carries all 50,
    and 51 are refused on create (LimitExceeded) and on update (InvalidParameter), changing nothing.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    tag = ctx.unique_name("sim2real-clscope")
    pool_id = idp.create_user_pool(PoolName=f"{tag}-pool", UserPoolTags={"sim2real": CHECK})[
        "UserPool"
    ]["Id"]

    def remove_pool() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(remove_pool)

    server = f"https://{tag}.example.com"
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=server,
        Name="catalog",
        Scopes=[{"ScopeName": f"op{n:02d}", "ScopeDescription": f"operation {n}"} for n in range(1, 52)],
    )
    every = [f"{server}/op{n:02d}" for n in range(1, 52)]
    limit_text = "The limit for user pool total allowed oauth scopes is: 50."

    over_name = f"{tag}-over"
    got = _code_and_message(
        lambda: idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=over_name,
            GenerateSecret=True,
            ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
            AllowedOAuthScopes=every,
        )
    )
    assert got == ("LimitExceededException", limit_text), (
        f"CreateUserPoolClient allowed 51 scopes answered {got!r}"
    )
    listed = [
        c["ClientName"]
        for page in idp.get_paginator("list_user_pool_clients").paginate(UserPoolId=pool_id)
        for c in page["UserPoolClients"]
    ]
    assert over_name not in listed, f"the refused app client is listed among {listed!r}"

    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"{tag}-fifty",
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
        AllowedOAuthScopes=every[:50],
    )["UserPoolClient"]

    token = idp.get_client_token(ClientId=app["ClientId"], Secret=app["ClientSecret"])
    granted = sorted(_jwt_body(token["ClientAuthenticationResult"]["AccessToken"])["scope"].split(" "))
    assert granted == sorted(every[:50]), (
        f"a client token with no scopes requested carries {len(granted)} scopes, expected the 50 "
        f"allowed; missing {sorted(set(every[:50]) - set(granted))!r}, extra "
        f"{sorted(set(granted) - set(every[:50]))!r}"
    )

    got = _code_and_message(
        lambda: idp.update_user_pool_client(
            UserPoolId=pool_id,
            ClientId=app["ClientId"],
            ClientName=f"{tag}-fifty",
            ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
            AllowedOAuthScopes=every,
        )
    )
    assert got == ("InvalidParameterException", limit_text), (
        f"UpdateUserPoolClient to 51 allowed scopes answered {got!r}"
    )
    kept = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=app["ClientId"])[
        "UserPoolClient"
    ]["AllowedOAuthScopes"]
    assert sorted(kept) == sorted(every[:50]), (
        f"the refused update left {len(kept)} allowed scopes; the 51st present: {every[50] in kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
