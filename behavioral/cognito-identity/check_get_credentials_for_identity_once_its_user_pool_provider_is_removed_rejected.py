"""get-credentials-for-identity-once-its-user-pool-provider-is-removed-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-credentials-for-identity-once-its-user-pool-provider-is-removed-rejected"
GROUP = "provider-configuration"
SERVICES = ["cognito-identity"]

_WAIT_S = 120.0
_POOL_OR_IDENTITY = "{region}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _signed_in_user(ctx, idp) -> tuple[str, str, str]:
    """A user pool, app client and confirmed user; returns ``(pool_id, client_id, id_token)``."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-provider-gone"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    assert re.fullmatch(re.escape(ctx.region) + "_[A-Za-z0-9]+", pool_id), (
        f"user pool id {pool_id[:14]!r}... is not <region>_<suffix>"
    )
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="signin", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("member")
    password = "Pw#" + ctx.unique_name("Zq9")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    return pool_id, client_id, auth["IdToken"]


def _grade_credentials(ctx, creds: dict, role_name: str, what: str) -> None:
    """Temporary keys shaped as STS session credentials that sign as the authenticated role."""
    assert re.fullmatch(r"ASIA[A-Z0-9]{16}", creds.get("AccessKeyId", "")), (
        f"{what}: access key id is not a 20-character temporary key id"
    )
    assert creds.get("SecretKey"), f"{what}: no secret key was vended"
    assert creds.get("SessionToken"), f"{what}: no session token was vended"
    assert creds.get("Expiration") and creds["Expiration"] > datetime.now(timezone.utc), (
        f"{what}: the credentials carry no future expiration"
    )
    caller = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity()["Arn"]
    prefix = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/"
    assert caller.startswith(prefix), (
        f"{what}: the session signs as {caller.split('/')[0]!r}, not the authenticated role"
    )


def _poll(fn, done, what: str):
    """Read ``fn()`` until ``done(result)``; raises naming ``what`` at the deadline."""
    deadline = time.monotonic() + _WAIT_S
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {_WAIT_S:.0f}s; last {result!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetCredentialsForIdentity vends for a user pool login only while the identity pool lists
    that provider: removing it refuses the same call, and restoring it vends again.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-integrating-user-pools-with-identity-pools.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    user_pool_id, client_id, id_token = _signed_in_user(ctx, idp)
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool_id}"
    listed = [{"ProviderName": provider, "ClientId": client_id, "ServerSideTokenCheck": False}]

    pool_name = ctx.unique_name("sim2real_provider_gone").replace("-", "_")
    pool_id = cid.create_identity_pool(
        IdentityPoolName=pool_name, AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=listed, IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    assert re.fullmatch(_POOL_OR_IDENTITY.format(region=re.escape(ctx.region)), pool_id), (
        f"identity pool id {pool_id[:14]!r}... is not <region>:<uuid>"
    )
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-provider-gone-auth")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Federated": "cognito-identity.amazonaws.com"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                      "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"}},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    logins = {provider: id_token}
    identity_id = cid.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    assert re.fullmatch(_POOL_OR_IDENTITY.format(region=re.escape(ctx.region)), identity_id), (
        f"GetId returned {identity_id[:14]!r}..., not <region>:<uuid>"
    )

    def vend():
        try:
            return cid.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            # A just-created role's trust may not accept the web identity yet.
            if exc.response["Error"]["Code"] == "InvalidIdentityPoolConfigurationException":
                return None
            raise

    first = _poll(vend, lambda r: r is not None, "credentials for the listed provider")
    assert first["IdentityId"] == identity_id, "credentials name another identity"
    _grade_credentials(ctx, first["Credentials"], role_name, "the listed provider")

    def configure(providers) -> None:
        cid.update_identity_pool(
            IdentityPoolId=pool_id, IdentityPoolName=pool_name,
            AllowUnauthenticatedIdentities=False, CognitoIdentityProviders=providers)

    configure([])
    described = cid.describe_identity_pool(IdentityPoolId=pool_id)
    assert described.get("CognitoIdentityProviders", []) == [], (
        f"providers after removal are {described.get('CognitoIdentityProviders')!r}"
    )

    def refused():
        try:
            cid.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        return None

    _poll(refused, lambda r: r is not None, "the refusal after removing the provider")
    got = _refusal(lambda: cid.get_credentials_for_identity(IdentityId=identity_id, Logins=logins))
    assert got == ("NotAuthorizedException", (
        "Logins don't match. Please include at least one valid login for this identity or identity pool.")), (
        f"credentials for the removed provider answered {got!r}"
    )
    still = cid.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert still == [provider], f"identity logins after the refusal are {still!r}, want the provider"

    configure(listed)
    again = _poll(vend, lambda r: r is not None, "credentials after restoring the provider")
    assert again["IdentityId"] == identity_id, "credentials after restore name another identity"
    _grade_credentials(ctx, again["Credentials"], role_name, "the restored provider")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
