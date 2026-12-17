"""derived-token-actor-on-impersonation-only-client-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'derived-token-actor-on-impersonation-only-client-rejected'
GROUP = 'token-exchange'
SERVICES = ['cognito-idp']

_OAUTH = {
    "AllowedOAuthFlowsUserPoolClient": True,
    "AllowedOAuthFlows": ["code"],
    "AllowedOAuthScopes": ["openid", "aws.cognito.signin.user.admin"],
    "CallbackURLs": ["https://example.com"],
    "SupportedIdentityProviders": ["COGNITO"],
}


def _delete_quietly_if_absent(undo, *absent: str):
    """Cleanup that re-raises every failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _denial(call):
    """Code and message of the refusal ``call`` raises; acceptance raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a {out.get('IssuedTokenType')!r} token")


def _payload(jwt: str) -> dict:
    """The JSON claims of a compact JWT."""
    seg = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _sign_in(idp, pool_id, client_id, name, word):
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=word, Permanent=True)
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": word},
    )["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A delegation exchange (an actor token present) is refused by a client allowed only
    impersonation, while the same exchange without the actor succeeds; adding the delegation
    flow lets the identical delegation through with an actor claim.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-txact"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_delete_quietly_if_absent(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} lacks the Region prefix"

    base_flows = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_TOKEN_EXCHANGE_IMPERSONATION"]
    app_name = ctx.unique_name("sim2real-txact-app")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=app_name, GenerateSecret=False, ExplicitAuthFlows=base_flows, **_OAUTH
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_delete_quietly_if_absent(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert client_id.isalnum() and len(client_id) == 26, f"app client id is {len(client_id)} chars"

    tokens = {}
    for role in ("person", "agent"):
        name = ctx.unique_name(f"tx{role}").lower()
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(_delete_quietly_if_absent(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n), "UserNotFoundException"
        ))
        tokens[role] = _sign_in(idp, pool_id, client_id, name, "Dl-Gat3d!" + name[-6:])

    def delegate():
        return idp.get_derived_token(
            ClientId=client_id,
            SubjectToken=tokens["person"],
            SubjectTokenType="ACCESS_TOKEN",
            ActorToken=tokens["agent"],
            ActorTokenType="ACCESS_TOKEN",
        )

    refused = _denial(delegate)
    assert refused == (
        "NotAuthorizedException",
        "User pool client does not support ALLOW_TOKEN_EXCHANGE_DELEGATION authentication flow",
    ), f"a delegation exchange on an impersonation-only client answered {refused!r}"

    direct = idp.get_derived_token(
        ClientId=client_id, SubjectToken=tokens["person"], SubjectTokenType="ACCESS_TOKEN"
    )
    direct_claims = _payload(direct["IssuedToken"])
    assert "act" not in direct_claims, f"the impersonation control carried an actor: {direct_claims['act']!r}"
    assert direct_claims["sub"] == _payload(tokens["person"])["sub"], "the control token names another user"

    idp.update_user_pool_client(
        UserPoolId=pool_id,
        ClientId=client_id,
        ClientName=app_name,
        ExplicitAuthFlows=base_flows + ["ALLOW_TOKEN_EXCHANGE_DELEGATION"],
        **_OAUTH,
    )
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"][
        "ExplicitAuthFlows"
    ]
    assert "ALLOW_TOKEN_EXCHANGE_DELEGATION" in flows, f"the delegation flow was not stored: {flows!r}"

    delegated = _payload(delegate()["IssuedToken"])
    assert delegated["sub"] == _payload(tokens["person"])["sub"], "the delegated token is not the subject's"
    agent = _payload(tokens["agent"])
    expected_act = {
        "sub": agent["sub"],
        "iss": agent["iss"],
        "token_type": "urn:ietf:params:oauth:token-type:access_token",
    }
    assert delegated.get("act") == expected_act, (
        f"actor claim {sorted((delegated.get('act') or {}).items())!r} does not name the actor token"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
