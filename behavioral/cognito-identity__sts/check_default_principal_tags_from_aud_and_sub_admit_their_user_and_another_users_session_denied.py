"""default-principal-tags-from-aud-and-sub-admit-their-user-and-another-users-session-denied."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-principal-tags-from-aud-and-sub-admit-their-user-and-another-users-session-denied"
GROUP = "attributes-for-access-control"
SERVICES = ["cognito-identity", "sts"]

_IDP = "cognito-identity.amazonaws.com"
_VENDED_SESSION = "CognitoIdentityCredentials"
_GATED = "dynamodb:ListTables"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# The default mapping for a user pool provider: tag key -> ID token claim.
_DEFAULT_TAGS = {"client": "aud", "username": "sub"}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with once fresh session keys are recognised.

    A call that succeeds raises; an unrecognised-token answer is retried up to 10 times.
    """
    pause = 1.0
    for attempt in range(10):
        try:
            got = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "UnrecognizedClientException" or attempt == 9:
                return code, exc.response["Error"].get("Message", "")
        else:
            raise AssertionError(f"expected a refusal, the call returned {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without a result")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _patient(fn, waiting_on: tuple[str, ...]):
    """``fn()`` retried up to 10 times while new IAM trust or grants still answer ``waiting_on``."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in waiting_on or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without a result")


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _sign_in(ctx, idp, user_pool: str, client_id: str) -> tuple[str, str]:
    """A new confirmed user's (sub, ID token)."""
    username = ctx.unique_name("member-")
    password = f"Aa1!{secrets.token_hex(12)}"
    idp.admin_create_user(UserPoolId=user_pool, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=user_pool, Username=username, Password=password,
                                Permanent=True)
    attrs = idp.admin_get_user(UserPoolId=user_pool, Username=username)["UserAttributes"]
    sub = next(a["Value"] for a in attrs if a["Name"] == "sub")
    assert re.fullmatch(_UUID, sub), f"the new user's sub is {sub!r}"
    token = idp.admin_initiate_auth(
        UserPoolId=user_pool, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]
    return sub, token


def _vended_session(ctx, ci_public, pool_id: str, provider: str, token: str):
    """The dynamodb and sts clients signed with the credentials vended for ``token``."""
    logins = {provider: token}
    identity = ci_public.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_UUID}", identity), (
        f"the sign-in was given identity {identity!r}"
    )
    creds = _patient(
        lambda: ci_public.get_credentials_for_identity(IdentityId=identity, Logins=logins),
        ("InvalidIdentityPoolConfigurationException",),
    )["Credentials"]
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    }
    return ctx.client("dynamodb", creds=keys), ctx.client("sts", creds=keys)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With default mappings, a user pool login's session is tagged client=aud and username=sub:
    a policy requiring one user's values admits that user's session and denies another user's.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/attributes-for-access-control.html
    """
    ci = ctx.client("cognito-identity")
    ci_public = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")

    user_pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-abac-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", user_pool), (
        f"the user pool was created with id {user_pool!r}"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=user_pool, ClientName=ctx.unique_name("sim2real-xsvc-abac-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"\w{1,128}", client_id), f"the app client was created as {client_id!r}"
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_abac").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": provider, "ClientId": client_id, "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_UUID}", pool_id), (
        f"the identity pool was created with id {pool_id!r}"
    )
    ci.set_principal_tag_attribute_map(
        IdentityPoolId=pool_id, IdentityProviderName=provider, UseDefaults=True)
    stored = ci.get_principal_tag_attribute_map(IdentityPoolId=pool_id,
                                                IdentityProviderName=provider)
    assert (stored["UseDefaults"], stored.get("PrincipalTags")) == (True, _DEFAULT_TAGS), (
        f"the default mapping reads back as {stored!r}"
    )

    owner_sub, owner_token = _sign_in(ctx, idp, user_pool, client_id)
    other_sub, other_token = _sign_in(ctx, idp, user_pool, client_id)
    assert owner_sub != other_sub, "two users of the pool share one sub"

    role = ctx.unique_name("sim2real-xsvc-abac-web-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": _IDP},
                "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
                "Condition": {
                    "StringEquals": {f"{_IDP}:aud": pool_id},
                    "ForAnyValue:StringLike": {f"{_IDP}:amr": "authenticated"},
                },
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the web identity role was created with ARN {role_arn!r}"
    )
    partition = role_arn.split(":")[1]
    tables_arn = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:table/*"
    iam.put_role_policy(
        RoleName=role, PolicyName="owner-only",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": _GATED,
                "Resource": tables_arn,
                "Condition": {"StringEquals": {
                    "aws:PrincipalTag/client": client_id,
                    "aws:PrincipalTag/username": owner_sub,
                }},
            }],
        }),
    )
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_VENDED_SESSION}"

    owner_ddb, owner_sts = _vended_session(ctx, ci_public, pool_id, provider, owner_token)
    owner_caller = _patient(owner_sts.get_caller_identity, ("InvalidClientTokenId",))["Arn"]
    assert owner_caller == session_arn, f"the first user's session signs as {owner_caller!r}"
    listed = _patient(lambda: owner_ddb.list_tables(Limit=1),
                      ("AccessDeniedException", "UnrecognizedClientException"))
    assert listed["ResponseMetadata"]["HTTPStatusCode"] == 200 and "TableNames" in listed, (
        f"the session tagged with the policy's values was not allowed to list: {listed!r}"
    )

    other_ddb, other_sts = _vended_session(ctx, ci_public, pool_id, provider, other_token)
    other_caller = _patient(other_sts.get_caller_identity, ("InvalidClientTokenId",))["Arn"]
    assert other_caller == session_arn, f"the second user's session signs as {other_caller!r}"
    denied = _refusal(lambda: other_ddb.list_tables(Limit=1))
    assert denied == ("AccessDeniedException", (
        f"User: {session_arn} is not authorized to perform: {_GATED} on resource: {tables_arn} "
        f"because no identity-based policy allows the {_GATED} action"
    )), f"the session whose username tag differs was answered {denied!r}"

    again = owner_ddb.list_tables(Limit=1)
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200 and "TableNames" in again, (
        f"after the refusal the tagged user's session was not allowed to list: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
