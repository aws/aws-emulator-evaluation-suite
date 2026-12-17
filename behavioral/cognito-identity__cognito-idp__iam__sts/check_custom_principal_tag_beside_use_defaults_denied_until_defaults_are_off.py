"""custom-principal-tag-beside-use-defaults-denied-until-defaults-are-off."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-principal-tag-beside-use-defaults-denied-until-defaults-are-off"
GROUP = "attributes-for-access-control"
SERVICES = ["cognito-identity", "cognito-idp", "iam", "sts"]

_FED = "cognito-identity.amazonaws.com"
_CUSTOM_KEY = "department"
_SESSION_NAME = "CognitoIdentityCredentials"
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _denial(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an accepted call raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be denied but answered {answer!r}")


def _teardown(undo, *not_found: str):
    """Cleanup running ``undo``; returns only on the resource's own not-found codes."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _do


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _session(ctx, ci, identity_id: str, logins: dict):
    """A cognito-idp client signed with credentials vended for the identity, and its caller ARN."""
    pause = 1.0
    for attempt in range(10):
        try:
            creds = ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
            break
        except ClientError as exc:
            # A new role's trust policy, sts:TagSession included, propagates after create.
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    keys = creds["Credentials"]
    signed = {
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretKey"],
        "aws_session_token": keys["SessionToken"],
    }
    caller = ctx.client("sts", creds=signed).get_caller_identity()["Arn"]
    return ctx.client("cognito-idp", creds=signed), caller


def _allowed(probe, budget_s: float):
    """``probe()``'s answer once it stops being denied, within ``budget_s`` of policy propagation."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return probe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
        time.sleep(2.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With UseDefaults on, a custom claim-to-tag pair in the same request never reaches the STS
    session: only the default aud/sub tags authorize, until UseDefaults is turned off.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/attributes-for-access-control.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-abacdef-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    user_pool, pool_arn = created["Id"], created["Arn"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", user_pool), (
        f"CreateUserPool answered a malformed pool id {user_pool!r}"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:cognito-idp:{re.escape(ctx.region)}:{ctx.account}:userpool/{re.escape(user_pool)}",
        pool_arn,
    ), f"CreateUserPool answered a malformed pool ARN {pool_arn!r}"
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=user_pool, ClientName="abac-defaults-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]+", app), f"CreateUserPoolClient answered a malformed id {app!r}"
    user = ctx.unique_name("tagged-")
    secret = f"Zz9#{ctx.unique_name('pw')}"
    made = idp.admin_create_user(UserPoolId=user_pool, Username=user, MessageAction="SUPPRESS")
    sub = {a["Name"]: a["Value"] for a in made["User"]["Attributes"]}["sub"]
    assert re.fullmatch(_GUID, sub), f"AdminCreateUser answered a malformed sub {sub!r}"
    idp.admin_set_user_password(UserPoolId=user_pool, Username=user, Password=secret,
                                Permanent=True)
    id_token = idp.admin_initiate_auth(
        UserPoolId=user_pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]
    assert re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", id_token), "the ID token is not a signed JWT"

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_abacdef").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": app}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", pool_id), (
        f"CreateIdentityPool answered a malformed id {pool_id!r}"
    )
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    mapped = ci.set_principal_tag_attribute_map(
        IdentityPoolId=pool_id, IdentityProviderName=provider, UseDefaults=True,
        PrincipalTags={_CUSTOM_KEY: "sub"},
    )
    defaults = mapped.get("PrincipalTags") or {}
    assert mapped["UseDefaults"] is True and sorted(defaults.values()) == ["aud", "sub"], (
        f"UseDefaults answered map {defaults!r}; the documented aud and sub defaults were expected"
    )
    assert _CUSTOM_KEY not in defaults, f"the custom pair was stored beside the defaults: {defaults!r}"
    sub_key = next(k for k, v in defaults.items() if v == "sub")

    role = ctx.unique_name("sim2real-xsvc-abacdef-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FED},
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
            "Condition": {
                "StringEquals": {f"{_FED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FED}:amr": "authenticated"},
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
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "cognito-idp:DescribeUserPool", "Resource": pool_arn,
             "Condition": {"StringEquals": {f"aws:PrincipalTag/{sub_key}": sub}}},
            {"Effect": "Allow", "Action": "cognito-idp:ListUserPoolClients", "Resource": pool_arn,
             "Condition": {"StringEquals": {f"aws:PrincipalTag/{_CUSTOM_KEY}": sub}}},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="tag-gated", PolicyDocument=json.dumps(grants))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    logins = {provider: id_token}
    identity_id = ci.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", identity_id), (
        f"GetId answered a malformed identity id {identity_id!r}"
    )
    budget = max(5.0, min(90.0, (ctx.time_left() or 300.0) / 4))

    tagged, caller = _session(ctx, ci, identity_id, logins)
    assert caller.endswith(f":assumed-role/{role}/{_SESSION_NAME}"), (
        f"the vended session signs as {caller!r}, not the authenticated role"
    )
    seen = _allowed(lambda: tagged.describe_user_pool(UserPoolId=user_pool), budget)
    assert seen["UserPool"]["Id"] == user_pool, "the default-tag grant read another user pool"
    custom = _denial(lambda: tagged.list_user_pool_clients(UserPoolId=user_pool, MaxResults=10))
    assert custom == (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: cognito-idp:ListUserPoolClients on "
        f"resource: {pool_arn} because no identity-based policy allows the "
        f"cognito-idp:ListUserPoolClients action",
    ), f"the grant keyed on the custom tag answered {custom!r} while UseDefaults was on"

    custom_map = ci.set_principal_tag_attribute_map(
        IdentityPoolId=pool_id, IdentityProviderName=provider, UseDefaults=False,
        PrincipalTags={_CUSTOM_KEY: "sub"},
    )
    assert custom_map["PrincipalTags"] == {_CUSTOM_KEY: "sub"}, (
        f"with UseDefaults off the stored map is {custom_map['PrincipalTags']!r}"
    )

    def _custom_session_lists():
        client, arn = _session(ctx, ci, identity_id, logins)
        return client, arn, client.list_user_pool_clients(UserPoolId=user_pool, MaxResults=10)

    retagged, caller2, listed = _allowed(_custom_session_lists, budget)
    assert [c["ClientId"] for c in listed["UserPoolClients"]] == [app], (
        f"the custom-tag grant listed {len(listed['UserPoolClients'])} app clients, expected ours"
    )
    dropped = _denial(lambda: retagged.describe_user_pool(UserPoolId=user_pool))
    assert dropped == (
        "AccessDeniedException",
        f"User: {caller2} is not authorized to perform: cognito-idp:DescribeUserPool on "
        f"resource: {pool_arn} because no identity-based policy allows the "
        f"cognito-idp:DescribeUserPool action",
    ), f"with UseDefaults off the default-tag grant answered {dropped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
