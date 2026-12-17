"""derived-token-impersonation-issues-usable-access-token."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'derived-token-impersonation-issues-usable-access-token'
GROUP = 'token-exchange'
SERVICES = ['cognito-idp']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a compact JWT."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"token is not a three-segment JWT: {len(parts)} segment(s)"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An impersonation exchange of a user's access token issues a new access token for the same
    user, with no actor claim, that GetUser accepts as that user's own.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-token-exchange.html
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-tx-pool")
    pool = idp.create_user_pool(
        PoolName=pool_name,
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} does not carry the Region prefix"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-tx-app"),
        GenerateSecret=False,
        ExplicitAuthFlows=[
            "ALLOW_ADMIN_USER_PASSWORD_AUTH",
            "ALLOW_REFRESH_TOKEN_AUTH",
            "ALLOW_TOKEN_EXCHANGE_IMPERSONATION",
        ],
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", "aws.cognito.signin.user.admin"],
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert client_id.isalnum() and len(client_id) == 26, f"client id has an unexpected shape: {len(client_id)} chars"

    username = ctx.unique_name("tx-user").lower()
    password = "Tx-Pa55word!" + username[-6:]
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": f"{username}@example.com"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username), "UserNotFoundException"
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    subject = auth["AccessToken"]
    subject_claims = _claims(subject)

    issued = idp.get_derived_token(
        ClientId=client_id,
        SubjectToken=subject,
        SubjectTokenType="ACCESS_TOKEN",
        RequestedTokenType="ACCESS_TOKEN",
    )
    assert issued["IssuedTokenType"] == "ACCESS_TOKEN", f"IssuedTokenType was {issued['IssuedTokenType']!r}"
    assert issued["TokenType"] == "Bearer", f"TokenType was {issued['TokenType']!r}"
    assert "RefreshToken" not in issued, f"a token exchange returned refresh material: {sorted(issued)!r}"
    token = issued["IssuedToken"]
    assert token != subject, "the issued token is the subject token itself, not a newly minted one"

    claims = _claims(token)
    sub = next(
        a["Value"]
        for a in idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
        if a["Name"] == "sub"
    )
    assert claims.get("sub") == sub, f"issued sub {claims.get('sub')!r} is not the user's sub"
    assert claims.get("token_use") == "access", f"issued token_use was {claims.get('token_use')!r}"
    assert claims.get("client_id") == client_id, "issued client_id claim is not the exchanging app client"
    assert claims.get("jti") != subject_claims.get("jti"), "issued token reuses the subject token's jti"
    assert claims.get("iss") == subject_claims.get("iss"), (
        f"issued iss {claims.get('iss')!r} differs from the subject token's {subject_claims.get('iss')!r}"
    )
    assert "act" not in claims, f"an impersonation exchange carried an actor claim: {claims.get('act')!r}"
    assert claims.get("exp", 0) - claims.get("iat", 0) == issued["ExpiresIn"], (
        f"exp-iat {claims.get('exp', 0) - claims.get('iat', 0)!r} != ExpiresIn {issued['ExpiresIn']!r}"
    )
    scopes = set(claims.get("scope", "").split())
    assert scopes == set(issued.get("Scopes", [])), (
        f"scope claim {sorted(scopes)!r} != Scopes {sorted(issued.get('Scopes', []))!r}"
    )
    assert scopes == {"aws.cognito.signin.user.admin"}, (
        f"issued scopes {sorted(scopes)!r}; the subject carried {subject_claims.get('scope')!r}"
    )

    me = idp.get_user(AccessToken=token)
    assert me["Username"] == username, f"GetUser with the issued token resolved {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
