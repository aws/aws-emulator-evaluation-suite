"""user-password-auth-id-and-access-tokens-split-identity-and-scope-claims-but-share-sub-and-iss."""
from __future__ import annotations

import base64
import json
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-password-auth-id-and-access-tokens-split-identity-and-scope-claims-but-share-sub-and-iss"
GROUP = "auth-state-machine"
SERVICES = ["cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"
USER_AUTH_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _claims(token: str) -> dict:
    """Decode a JWT's payload segment without verifying the signature."""
    parts = token.split(".")
    assert len(parts) == 3, f"not a well-formed JWT (header.payload.signature): {token[:24]!r}..."
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sub_attribute(user_attributes: list) -> str | None:
    for attr in user_attributes:
        if attr["Name"] == "sub":
            return attr["Value"]
    return None


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_PASSWORD_AUTH's IdToken and AccessToken carry client identity under disjoint claim
    names (aud vs client_id), only the AccessToken carries scope 'aws.cognito.signin.user.admin',
    and both share one issuer naming cognito-idp, the region and the pool, and AdminGetUser's sub.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-cip-pool-"))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda _p=pool_id: idp.delete_user_pool(UserPoolId=_p),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-cip-client-"),
        ExplicitAuthFlows=list(USER_AUTH_FLOWS),
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda _p=pool_id, _c=client_id: idp.delete_user_pool_client(UserPoolId=_p, ClientId=_c),
        "ResourceNotFoundException"))
    username = ctx.unique_name("sim2real-behav-cip-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda _p=pool_id, _u=username: idp.admin_delete_user(UserPoolId=_p, Username=_u),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD, Permanent=True)

    result = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": PASSWORD},
    )["AuthenticationResult"]
    id_claims = _claims(result["IdToken"])
    access_claims = _claims(result["AccessToken"])

    assert id_claims.get("token_use") == "id", f"IdToken token_use is {id_claims.get('token_use')!r}, expected 'id'"
    assert access_claims.get("token_use") == "access", (
        f"AccessToken token_use is {access_claims.get('token_use')!r}, expected 'access'"
    )

    # client identity: the IdToken carries it under `aud`, the AccessToken under `client_id`,
    # and each token carries exactly one of the two names, never the other's.
    assert id_claims.get("aud") == client_id, f"IdToken aud is {id_claims.get('aud')!r}, expected {client_id!r}"
    assert "client_id" not in id_claims, f"IdToken must not carry a client_id claim, got {id_claims.get('client_id')!r}"
    assert access_claims.get("client_id") == client_id, (
        f"AccessToken client_id is {access_claims.get('client_id')!r}, expected {client_id!r}"
    )
    assert "aud" not in access_claims, f"AccessToken must not carry an aud claim, got {access_claims.get('aud')!r}"

    # scope: only the AccessToken carries it.
    assert access_claims.get("scope") == "aws.cognito.signin.user.admin", (
        f"AccessToken scope is {access_claims.get('scope')!r}, expected 'aws.cognito.signin.user.admin'"
    )
    assert "scope" not in id_claims, f"IdToken must not carry a scope claim, got {id_claims.get('scope')!r}"

    # sub and iss are shared between the two tokens.
    assert id_claims.get("sub") == access_claims.get("sub"), (
        f"IdToken sub {id_claims.get('sub')!r} and AccessToken sub {access_claims.get('sub')!r} must match"
    )
    # The issuer is graded by its labels (scheme, service, region, pool id), never its domain.
    issuer = urllib.parse.urlsplit(id_claims.get("iss") or "")
    issuer_labels = (issuer.scheme, (issuer.hostname or "").split(".")[:2], issuer.path)
    want_labels = ("https", ["cognito-idp", ctx.region], f"/{pool_id}")
    assert issuer_labels == want_labels, (
        f"IdToken iss {id_claims.get('iss')!r} has labels {issuer_labels!r}, expected {want_labels!r}"
    )
    assert access_claims.get("iss") == id_claims.get("iss"), (
        f"AccessToken iss {access_claims.get('iss')!r} must equal the IdToken iss {id_claims.get('iss')!r}"
    )

    # the shared sub is the user's identity, independently confirmed through AdminGetUser.
    admin_sub = _sub_attribute(idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"])
    assert admin_sub == id_claims.get("sub"), (
        f"AdminGetUser sub attribute {admin_sub!r} must equal the IdToken/AccessToken sub {id_claims.get('sub')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
