"""get-credentials-for-identity-another-users-token-for-the-identity-rejected."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-credentials-for-identity-another-users-token-for-the-identity-rejected"
GROUP = "enhanced-flow"
SERVICES = ["cognito-identity"]

# A pool's freshly assigned role is not trusted until IAM has propagated it.
_ROLE_PROPAGATING = "InvalidIdentityPoolConfigurationException"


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


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: keys {sorted(answer)!r}")


def _sign_in(idp, pool_id, client_id, user):
    """Create ``user`` with a permanent password and return its ID token."""
    secret = f"Bb2#{uuid.uuid4().hex}"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, TemporaryPassword=secret, MessageAction="SUPPRESS"
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]


def _claim(token: str, name: str):
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))[name]


def _vend(ci, identity_id, logins):
    """GetCredentialsForIdentity, retried only while the pool's new role propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _ROLE_PROPAGATING or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _session_arn(ctx, vended):
    creds = vended["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return sts.get_caller_identity()["Arn"]


def _pool_identities(ci, pool_id, expected):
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
    """GetCredentialsForIdentity vends for the IdentityId GetId returned only with that user's own
    Logins: a second user's token of the same provider is refused and creates or links nothing.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    user_pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-twouser-"), UserPoolTags={"sim2real": GROUP}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool), "ResourceNotFoundException")
    )
    app = idp.create_user_pool_client(
        UserPoolId=user_pool,
        ClientName="sim2real-twouser-app",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    first_token = _sign_in(idp, user_pool, app, "first-user")
    second_token = _sign_in(idp, user_pool, app, "second-user")
    provider = _claim(first_token, "iss").split("://", 1)[-1]
    assert _claim(first_token, "sub") != _claim(second_token, "sub"), "both users share a sub"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_twouser_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": app}],
        IdentityPoolTags={"sim2real": GROUP},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-twouser-auth-")
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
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
        }),
        Tags=[{"Key": "sim2real", "Value": GROUP}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ci.set_identity_pool_roles(
        IdentityPoolId=pool_id,
        Roles={"authenticated": iam.get_role(RoleName=role_name)["Role"]["Arn"]},
    )

    first_id = ci.get_id(IdentityPoolId=pool_id, Logins={provider: first_token})["IdentityId"]
    own = _vend(ci, first_id, {provider: first_token})
    assert own["IdentityId"] == first_id, "the user's own Logins vended for another identity"
    arn = _session_arn(ctx, own)
    assert f":assumed-role/{role_name}/" in arn, (
        f"the vended session is not the pool's authenticated role (role matched={role_name in arn})"
    )

    got = _refused(lambda: ci.get_credentials_for_identity(
        IdentityId=first_id, Logins={provider: second_token}
    ))
    assert got == ("NotAuthorizedException", "Logins don't match. Please include at least one valid login for this identity or identity pool."), (
        f"the second user's token for the first user's identity answered {got!r}"
    )

    held = _pool_identities(ci, pool_id, first_id)
    assert held == [first_id], f"the pool holds {len(held)} identities after the refusal, expected 1"
    logins = ci.describe_identity(IdentityId=first_id).get("Logins", [])
    assert logins == [provider], f"the identity holds {len(logins)} logins after the refusal, expected 1"

    second_id = ci.get_id(IdentityPoolId=pool_id, Logins={provider: second_token})["IdentityId"]
    assert second_id != first_id, "GetId resolved the second user to the first user's identity"
    theirs = _vend(ci, second_id, {provider: second_token})
    assert theirs["IdentityId"] == second_id, "the second user's own Logins vended for another identity"
    again = _vend(ci, first_id, {provider: first_token})
    assert again["IdentityId"] == first_id, "the first user's identity stopped vending after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
