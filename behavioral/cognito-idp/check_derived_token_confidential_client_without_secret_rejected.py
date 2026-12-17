"""derived-token-confidential-client-without-secret-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'derived-token-confidential-client-without-secret-rejected'
GROUP = 'token-exchange'
SERVICES = ['cognito-idp']


def _drop(undo, *not_found: str):
    """Teardown that tolerates only the given not-found codes and raises on anything else."""

    def inner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return inner


def _refused_with(call):
    """The refusal ``call`` raises as (code, message); an accepted call raises AssertionError."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {sorted(reply)!r}")


def _secret_hash(username: str, client_id: str, secret: str) -> str:
    """SECRET_HASH: base64 HMAC-SHA256 of username + client id, keyed by the client secret."""
    mac = hmac.new(secret.encode(), (username + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(mac).decode()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A confidential app client's token exchange is refused when the request omits its secret,
    and the identical request carrying the secret issues a token for the subject user.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetDerivedToken.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-txsec"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} lacks the Region prefix"

    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-txsec-app"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_TOKEN_EXCHANGE_IMPERSONATION",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", "aws.cognito.signin.user.admin"],
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    client_id, client_secret = app["ClientId"], app["ClientSecret"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert client_id.isalnum() and len(client_id) == 26, f"app client id is {len(client_id)} chars"
    assert 24 <= len(client_secret) <= 64, f"client secret length {len(client_secret)} is outside 24-64"

    member = ctx.unique_name("txsec").lower()
    pw = "Cf-Dent1al$" + member[-6:]
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member), "UserNotFoundException"
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=pw, Permanent=True)
    subject = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={
            "USERNAME": member,
            "PASSWORD": pw,
            "SECRET_HASH": _secret_hash(member, client_id, client_secret),
        },
    )["AuthenticationResult"]["AccessToken"]

    request = {"ClientId": client_id, "SubjectToken": subject, "SubjectTokenType": "ACCESS_TOKEN"}
    got = _refused_with(lambda: idp.get_derived_token(**request))
    assert got == ("NotAuthorizedException", "Invalid client or secret"), (
        f"an exchange omitting the client secret answered {got!r}"
    )

    issued = idp.get_derived_token(ClientSecret=client_secret, **request)
    assert issued["IssuedTokenType"] == "ACCESS_TOKEN", f"IssuedTokenType was {issued['IssuedTokenType']!r}"
    who = idp.get_user(AccessToken=issued["IssuedToken"])
    assert who["Username"] == member, f"the token issued with the secret resolved {who['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
