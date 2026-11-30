"""principal-tag-from-changed-user-attribute-denied-until-restored."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "principal-tag-from-changed-user-attribute-denied-until-restored"
GROUP = "attribute-based-access"
SERVICES = ["cognito-identity", "cognito-idp", "iam", "sts"]

_TAG = "dept"
_ALLOWED = "engineering"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retrying(fn, codes: set[str], budget_s: float):
    """``fn()``, retried while it fails with one of ``codes`` (IAM and trust propagation)."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > deadline or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A user attribute mapped to a principal tag decides what the vended credentials may do: once
    the attribute changes, the next sign-in's credentials are denied, earlier ones keep their tag.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/attributes-for-access-control.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-abac-"),
        Schema=[{"Name": _TAG, "AttributeDataType": "String", "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="abac",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-user-")
    password = "Aa1!" + secrets.token_urlsafe(16)
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": f"custom:{_TAG}", "Value": _ALLOWED}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    identity_pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_abac_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=identity_pool_id),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-abac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": identity_pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    gate = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "cognito-idp:DescribeUserPool",
            "Resource": pool_arn,
            "Condition": {"StringEquals": {f"aws:PrincipalTag/{_TAG}": _ALLOWED}},
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="tag-gate", PolicyDocument=json.dumps(gate))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tag-gate"), "NoSuchEntity"))

    ci.set_identity_pool_roles(IdentityPoolId=identity_pool_id, Roles={"authenticated": role_arn})
    mapped = ci.set_principal_tag_attribute_map(
        IdentityPoolId=identity_pool_id, IdentityProviderName=provider, UseDefaults=False,
        PrincipalTags={_TAG: f"custom:{_TAG}"},
    )
    assert mapped["PrincipalTags"] == {_TAG: f"custom:{_TAG}"}, f"tag map stored as {mapped!r}"

    def sign_in() -> str:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]["IdToken"]

    def vend(id_token: str) -> dict:
        logins = {provider: id_token}
        identity_id = ci.get_id(IdentityPoolId=identity_pool_id, Logins=logins)["IdentityId"]
        creds = _retrying(
            lambda: ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins),
            {"InvalidIdentityPoolConfigurationException"}, 90.0,
        )["Credentials"]
        return {"aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretKey"],
                "aws_session_token": creds["SessionToken"]}

    first_token = sign_in()
    assert _claims(first_token)[f"custom:{_TAG}"] == _ALLOWED, (
        f"the first ID token carries {_claims(first_token).get(f'custom:{_TAG}')!r}"
    )
    first = vend(first_token)
    caller = ctx.client("sts", creds=first).get_caller_identity()
    assert caller["Account"] == ctx.account and caller["Arn"].startswith(
        f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/"
    ), "the vended credentials are not a session of the identity pool's authenticated role"
    first_idp = ctx.client("cognito-idp", creds=first)
    seen = _retrying(lambda: first_idp.describe_user_pool(UserPoolId=pool_id),
                     {"AccessDeniedException"}, 90.0)
    assert seen["UserPool"]["Id"] == pool_id, "the tag-allowed session read another user pool"

    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": f"custom:{_TAG}", "Value": "sales"}],
    )
    changed_token = sign_in()
    assert _claims(changed_token)[f"custom:{_TAG}"] == "sales", (
        f"the ID token after the change carries {_claims(changed_token).get(f'custom:{_TAG}')!r}"
    )
    changed = vend(changed_token)
    changed_arn = ctx.client("sts", creds=changed).get_caller_identity()["Arn"]
    got = _refusal(lambda: ctx.client("cognito-idp", creds=changed).describe_user_pool(
        UserPoolId=pool_id))
    code, message = got
    # The denied session and the pool sit between the fixed ends; each is matched by membership.
    assert (
        code == "AccessDeniedException"
        and message.startswith("User: arn:aws:sts::")
        and message.endswith(
            " because no identity-based policy allows the cognito-idp:DescribeUserPool action")
        and " is not authorized to perform: cognito-idp:DescribeUserPool on resource: " in message
        and changed_arn in message and pool_arn in message
    ), f"credentials tagged {_TAG}=sales gave {got!r}"

    still = first_idp.describe_user_pool(UserPoolId=pool_id)
    assert still["UserPool"]["Id"] == pool_id, "credentials vended before the change lost access"

    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": f"custom:{_TAG}", "Value": _ALLOWED}],
    )
    restored = vend(sign_in())
    again = ctx.client("cognito-idp", creds=restored).describe_user_pool(UserPoolId=pool_id)
    assert again["UserPool"]["Id"] == pool_id, "credentials after restoring the attribute were denied"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
