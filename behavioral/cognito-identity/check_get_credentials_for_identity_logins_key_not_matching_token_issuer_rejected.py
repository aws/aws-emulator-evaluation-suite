"""get-credentials-for-identity-logins-key-not-matching-token-issuer-rejected."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-credentials-for-identity-logins-key-not-matching-token-issuer-rejected"
GROUP = "enhanced-flow"
SERVICES = ["cognito-identity"]

# The trust policy of a role the pool's roles take effect only once IAM has propagated it.
_NOT_YET_TRUSTED = "InvalidIdentityPoolConfigurationException"


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: keys {sorted(answer)!r}")


def _issuer(id_token: str) -> str:
    body = id_token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["iss"]


def _signed_in_user_pool(ctx, idp, label: str):
    """A user pool with one app client and one user; returns ``(provider_name, client_id, id_token)``."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-issuer-{label}-"),
        UserPoolTags={"sim2real": GROUP},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"sim2real-{label}-app",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user, secret = f"user-{label}", f"Aa1!{uuid.uuid4().hex}"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, TemporaryPassword=secret, MessageAction="SUPPRESS"
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]
    issuer = _issuer(token)
    return issuer.split("://", 1)[-1], client_id, token


def _credentials(ci, identity_id, logins):
    """GetCredentialsForIdentity, waiting out the propagation of the role the pool just took."""
    delay = 1.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_YET_TRUSTED or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _listed_ids(ci, pool_id, expected):
    """The pool's identity ids (one page holds them all) once ``expected`` lists, polled for 30 s."""
    deadline = time.monotonic() + 30
    while True:
        ids = [i["IdentityId"] for i in ci.list_identities(IdentityPoolId=pool_id, MaxResults=60)["Identities"]]
        if expected in ids or time.monotonic() > deadline:
            return ids
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """GetCredentialsForIdentity refuses a user-pool ID token filed under another configured
    provider's Logins key, linking nothing, while the key equal to the token's issuer vends.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-integrating-user-pools-with-identity-pools.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    key_a, client_a, token_a = _signed_in_user_pool(ctx, idp, "a")
    key_b, client_b, token_b = _signed_in_user_pool(ctx, idp, "b")
    assert key_a != key_b, "two user pools issued tokens under the same issuer"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_issuerkey_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": key_a, "ClientId": client_a, "ServerSideTokenCheck": False},
            {"ProviderName": key_b, "ClientId": client_b, "ServerSideTokenCheck": False},
        ],
        IdentityPoolTags={"sim2real": GROUP},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-issuerkey-auth-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
            },
        }],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": GROUP}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    identity_id = ci.get_id(IdentityPoolId=pool_id, Logins={key_a: token_a})["IdentityId"]
    vended = _credentials(ci, identity_id, {key_a: token_a})
    assert vended["IdentityId"] == identity_id and vended["Credentials"].get("SessionToken"), (
        "the token under its own issuer's key did not vend a session for its identity"
    )

    got = _refusal(lambda: ci.get_credentials_for_identity(
        IdentityId=identity_id, Logins={key_b: token_a}
    ))
    assert got == ("NotAuthorizedException", "Invalid login token. Issuer doesn't match providerName"), (
        f"the token under the other provider's key answered {got!r}"
    )

    logins = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert logins == [key_a], (
        f"after the refusal the identity holds {len(logins)} logins, expected only its own issuer's "
        f"(other provider linked={key_b in logins})"
    )
    held = _listed_ids(ci, pool_id, identity_id)
    assert held == [identity_id], f"the pool holds {len(held)} identities after the refusal, expected 1"

    identity_b = ci.get_id(IdentityPoolId=pool_id, Logins={key_b: token_b})["IdentityId"]
    neighbour = _credentials(ci, identity_b, {key_b: token_b})
    assert identity_b != identity_id and neighbour["IdentityId"] == identity_b, (
        "the other provider's own token under its own key did not vend for a distinct identity"
    )
    again = _credentials(ci, identity_id, {key_a: token_a})
    assert again["IdentityId"] == identity_id, "the original identity stopped vending after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
