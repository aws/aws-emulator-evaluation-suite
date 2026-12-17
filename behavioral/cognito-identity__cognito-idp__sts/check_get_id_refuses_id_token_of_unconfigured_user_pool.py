"""get-id-refuses-id-token-of-unconfigured-user-pool."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-refuses-id-token-of-unconfigured-user-pool"
GROUP = "user-pool-federation"
SERVICES = ["cognito-identity", "cognito-idp", "sts"]

_TAG = "user-pool-token-get-id"
_FEDERATED = "cognito-identity.amazonaws.com"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _issuer(token: str) -> str:
    """The token's ``iss`` claim without the scheme: the provider name an identity pool keys it by."""
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return claims["iss"].removeprefix("https://")


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _bounded(fn, transient: tuple[str, ...]):
    """``fn()``, retried at most 10 times with backoff while a new role propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _signed_in(ctx, idp, label: str) -> dict:
    """A user pool, an app client and a confirmed user of the check's own; returns its ID token."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
        UserPoolTags={"sim2real": _TAG},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    client = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-xsvc-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("member-")
    password = f"Pw1!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=username, Password=password,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    return {"pool": pool, "client": client, "token": auth["IdToken"]}


def _identities(ci, pool_id: str) -> list[str]:
    ids, token = [], None
    while True:
        kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = ci.list_identities(**kwargs)
        ids.extend(i["IdentityId"] for i in page.get("Identities", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetId finds or creates the identity of a user pool ID token from the pool's configured user
    pool, which then vends that role's STS session; a token from another user pool is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/getting-started-identity-pools-application.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    ci_unsigned = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")

    trusted = _signed_in(ctx, idp, "trusted")
    stranger = _signed_in(ctx, idp, "stranger")
    provider = _issuer(trusted["token"])

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_upfed").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": trusted["client"],
                                   "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": _TAG},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-upfed-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FEDERATED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FEDERATED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FEDERATED}:amr": "authenticated"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    _bounded(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool_id, Roles={"authenticated": role_arn}),
        ("InvalidParameterException", "AccessDeniedException"))

    logins = {provider: trusted["token"]}
    identity_id = ci_unsigned.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    found = ci_unsigned.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    assert found == identity_id, (
        f"a second GetId with the same ID token returned another identity: {found!r}"
    )
    described = ci.describe_identity(IdentityId=identity_id)
    assert described["Logins"] == [provider], (
        f"the identity holds logins {described['Logins']!r}, not the configured user pool"
    )

    vended = _bounded(lambda: ci_unsigned.get_credentials_for_identity(
        IdentityId=identity_id, Logins=logins),
        ("InvalidIdentityPoolConfigurationException", "NotAuthorizedException"))
    creds = vended["Credentials"]
    caller = _bounded(ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity, ("InvalidClientTokenId",))
    assert f":assumed-role/{role}/" in caller["Arn"], (
        f"the user pool identity's credentials sign as {caller['Arn']!r}, not the role"
    )

    stranger_provider = _issuer(stranger["token"])
    refused = _refusal(lambda: ci_unsigned.get_id(
        IdentityPoolId=pool_id, Logins={stranger_provider: stranger["token"]}))
    assert refused == ("NotAuthorizedException",
                       "Token is not from a supported provider of this identity pool."), (
        f"an ID token from an unconfigured user pool answered {refused!r}"
    )
    held = _identities(ci, pool_id)
    assert held == [identity_id], (
        f"after the refusal the identity pool holds {len(held)} identities, expected only the one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
