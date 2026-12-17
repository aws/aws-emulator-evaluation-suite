"""user-pool-access-token-rejected-where-its-id-token-vends-the-authenticated-role."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-access-token-rejected-where-its-id-token-vends-the-authenticated-role"
GROUP = "cross-service"
SERVICES = ["cognito-identity", "cognito-idp", "iam"]

_FEDERATED = "cognito-identity.amazonaws.com"
_POLICY_NAME = "read-own-role"
# An access token names its app client in client_id and carries no aud claim.
_ACCESS_TOKEN_REFUSAL = ("NotAuthorizedException", "Invalid login token. Missing a required claim: aud")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _retry(fn, code: str, phase: str):
    """``fn()``, retrying only ``code`` while new IAM state propagates (10 attempts, backoff)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            if attempt == 9:
                raise AssertionError(
                    f"[{phase}] still refused after 10 attempts: {exc.response['Error']!r}"
                ) from exc
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _identities(ci, pool_id: str) -> list:
    """Every identity id the identity pool lists, across pages."""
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
    """An identity pool takes a user pool's ID token as the login, not its access token: GetId
    and GetCredentialsForIdentity refuse the access token of the same sign-in and create nothing,
    while the ID token yields an identity whose credentials IAM accepts as the authenticated role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-integrating-user-pools-with-identity-pools.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    user_pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-"), UserPoolTags={"sim2real": "id-token-login"}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=user_pool_id), "ResourceNotFoundException"
    ))
    client_id = idp.create_user_pool_client(
        UserPoolId=user_pool_id,
        ClientName=ctx.unique_name("sim2real-xsvc-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("member-")
    password = ctx.unique_name("Pw1!")
    idp.admin_create_user(
        UserPoolId=user_pool_id, Username=username, TemporaryPassword=password,
        MessageAction="SUPPRESS",
    )
    idp.admin_set_user_password(
        UserPoolId=user_pool_id, Username=username, Password=password, Permanent=True
    )
    tokens = idp.admin_initiate_auth(
        UserPoolId=user_pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    id_token, access_token = tokens["IdToken"], tokens["AccessToken"]
    id_claims, access_claims = _claims(id_token), _claims(access_token)
    assert id_claims["token_use"] == "id" and access_claims["token_use"] == "access", (
        f"token_use claims are {id_claims['token_use']!r} and {access_claims['token_use']!r}"
    )
    assert id_claims["iss"] == access_claims["iss"], "the two tokens of one sign-in name two issuers"
    assert id_claims["aud"] == client_id and "aud" not in access_claims, (
        f"the ID token's aud matches the client: {id_claims['aud'] == client_id}; "
        f"access token claims are {sorted(access_claims)!r}"
    )
    provider = id_claims["iss"].split("://", 1)[-1]

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id}],
        IdentityPoolTags={"sim2real": "id-token-login"},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(
        lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))

    role_name = ctx.unique_name("sim2real-xsvc-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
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
        }),
        Tags=[{"Key": "sim2real", "Value": "id-token-login"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName=_POLICY_NAME,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    # The access token is refused as a login, and no identity comes of it.
    refused = _refusal(lambda: ci.get_id(
        IdentityPoolId=pool_id, AccountId=ctx.account, Logins={provider: access_token}
    ))
    assert refused == _ACCESS_TOKEN_REFUSAL, f"GetId with the access token gave {refused!r}"
    assert _identities(ci, pool_id) == [], "the refused GetId left an identity in the pool"

    # Control: the ID token of the same sign-in yields an identity the pool lists.
    identity_id = ci.get_id(
        IdentityPoolId=pool_id, AccountId=ctx.account, Logins={provider: id_token}
    )["IdentityId"]
    listed = _identities(ci, pool_id)
    for _ in range(30):
        if identity_id in listed:
            break
        time.sleep(1.0)  # the listing may show a new identity late
        listed = _identities(ci, pool_id)
    assert listed == [identity_id], (
        "the pool does not list exactly the identity the ID token produced"
    )

    # The same identity is refused credentials for the access token, and granted them for the ID token.
    vend_refused = _refusal(lambda: ci.get_credentials_for_identity(
        IdentityId=identity_id, Logins={provider: access_token}
    ))
    assert vend_refused == _ACCESS_TOKEN_REFUSAL, (
        f"GetCredentialsForIdentity with the access token gave {vend_refused!r}"
    )
    creds = _retry(lambda: ci.get_credentials_for_identity(
        IdentityId=identity_id, Logins={provider: id_token}
    ), "InvalidIdentityPoolConfigurationException", "ID token vend")["Credentials"]
    member_iam = ctx.client("iam", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    read = _retry(lambda: member_iam.get_role(RoleName=role_name), "AccessDenied",
                  "authenticated session reads its role")
    assert read["Role"]["Arn"] == role_arn, "the vended session read back another role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
