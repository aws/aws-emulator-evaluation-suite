"""basic-flow-open-id-token-refused-for-a-login-with-a-forged-signature."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-open-id-token-refused-for-a-login-with-a-forged-signature"
GROUP = "basic-flow-login-validation"
SERVICES = ["cognito-identity", "cognito-idp", "sts"]

_ISSUER = "cognito-identity.amazonaws.com"
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refused_with(call) -> tuple[str, str]:
    """The (code, message) pair ``call`` fails with; success is itself a failure."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _gone_ok(delete, *missing: str):
    """A teardown calling ``delete``; only the resource's own not-found codes are swallowed."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _jwt_body(token: str) -> dict:
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _forge(token: str) -> str:
    """The same header and claims under a signature whose first byte differs."""
    head, body, sig = token.split(".")
    swapped = "B" if sig[0] != "B" else "C"
    return ".".join((head, body, swapped + sig[1:]))


def _web_identity(sts, role_arn: str, token: str, session: str) -> dict:
    """AssumeRoleWithWebIdentity with a bounded retry while a new role's trust propagates."""
    wait = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError("the role's trust never took effect")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetOpenIdToken refuses a user pool ID token whose signature was altered and records no
    login, while the untouched token yields an OpenID token STS exchanges for the trusting role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    ci_anon = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")

    user_pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-forged-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", user_pool), (
        f"CreateUserPool answered a malformed pool id {user_pool!r}"
    )
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=user_pool),
                            "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=user_pool, ClientName="forged-signature-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]+", app), f"CreateUserPoolClient answered a malformed id {app!r}"
    username = ctx.unique_name("signer-")
    password = f"Aa1!{ctx.unique_name('pw')}"
    idp.admin_create_user(UserPoolId=user_pool, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=user_pool, Username=username, Password=password,
                                Permanent=True)
    id_token = idp.admin_initiate_auth(
        UserPoolId=user_pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool}"
    assert _jwt_body(id_token).get("aud") == app, "the ID token names another app client"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_forged").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        AllowClassicFlow=True,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": app}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", pool_id), (
        f"CreateIdentityPool answered a malformed id {pool_id!r}"
    )
    ctx.on_cleanup(_gone_ok(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                            "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-forged-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_ISSUER}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_ISSUER}:amr": "authenticated"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole answered a malformed ARN {role_arn!r}"
    )
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    identity_id = ci_anon.get_id(IdentityPoolId=pool_id, Logins={provider: id_token})["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", identity_id), (
        f"GetId answered a malformed id {identity_id!r}"
    )

    forged = _forge(id_token)
    refused = _refused_with(lambda: ci_anon.get_open_id_token(
        IdentityId=identity_id, Logins={provider: forged}))
    assert refused == ("NotAuthorizedException", "Invalid login token. Token signature invalid."), (
        f"GetOpenIdToken with a login whose signature was altered answered {refused!r}"
    )
    held = ci.describe_identity(IdentityId=identity_id).get("Logins")
    assert held == [provider], f"after the refusal the identity lists logins {held!r}"

    issued = ci_anon.get_open_id_token(IdentityId=identity_id, Logins={provider: id_token})
    assert issued["IdentityId"] == identity_id, (
        f"the untouched login was answered for {issued['IdentityId']!r}, not its own identity"
    )
    claims = _jwt_body(issued["Token"])
    assert claims.get("aud") == pool_id and claims.get("sub") == identity_id, (
        f"the OpenID token names aud/sub {claims.get('aud')!r}/{claims.get('sub')!r}"
    )
    assert provider in claims.get("amr", []), (
        f"the OpenID token's amr {claims.get('amr')!r} does not name the user pool login"
    )

    session = "forged-signature-control"
    assumed = _web_identity(sts_anon, role_arn, issued["Token"], session)
    assert assumed["SubjectFromWebIdentityToken"] == identity_id, (
        "STS resolved the OpenID token to another subject"
    )
    creds = assumed["Credentials"]
    who = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity()
    assert who["Account"] == ctx.account, "the exchanged session belongs to another account"
    assert who["Arn"].endswith(f":assumed-role/{role}/{session}"), (
        f"the exchanged session signs as {who['Arn']!r}, not the trusting role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
