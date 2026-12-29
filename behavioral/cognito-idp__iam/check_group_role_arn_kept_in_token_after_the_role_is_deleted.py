"""group-role-arn-kept-in-token-after-the-role-is-deleted."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-role-arn-kept-in-token-after-the-role-is-deleted"
GROUP = "group-roles"
SERVICES = ["cognito-idp", "iam"]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo()`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload of a compact JWT."""
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    return _claims(result["IdToken"])


def _role_gone(iam, name: str, budget_s: float) -> None:
    """Poll GetRole until IAM answers NoSuchEntity for the deleted role."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"GetRole still returns the role {budget_s}s after DeleteRole")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's RoleArn reaches its members' ID tokens as cognito:roles and cognito:preferred_role,
    and deleting that IAM role changes neither the group nor the claims of a token issued after.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-user-groups.html
    """
    iam = ctx.client("iam")
    idp = ctx.client("cognito-idp")

    role_name = ctx.unique_name("sim2real-xsvc-grouprole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for {role_name!r}")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-grouprole-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        "CreateUserPool returned an Id of unexpected shape")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="members", ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH",
                                                                    "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), "CreateUserPoolClient returned a ClientId of unexpected shape"

    username = "member-one"
    password = "Pw-" + ctx.unique_name("x")[-12:] + "a1A!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    group = idp.create_group(GroupName="readers", UserPoolId=pool_id, RoleArn=role_arn, Precedence=1)["Group"]
    assert group["RoleArn"] == role_arn, f"CreateGroup stored RoleArn {group.get('RoleArn')!r}"
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName="readers")

    before = _sign_in(idp, pool_id, client_id, username, password)
    got = (before.get("cognito:groups"), before.get("cognito:roles"), before.get("cognito:preferred_role"))
    assert got == (["readers"], [role_arn], role_arn), (
        f"the ID token carried groups/roles/preferred_role {got!r}, expected the group's own role")

    iam.delete_role(RoleName=role_name)
    _role_gone(iam, role_name, 120.0)

    stored = idp.get_group(GroupName="readers", UserPoolId=pool_id)["Group"].get("RoleArn")
    assert stored == role_arn, f"after DeleteRole the group's RoleArn reads {stored!r}"
    after = _sign_in(idp, pool_id, client_id, username, password)
    got = (after.get("cognito:roles"), after.get("cognito:preferred_role"))
    assert got == ([role_arn], role_arn), (
        f"a token issued after DeleteRole carried roles/preferred_role {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
