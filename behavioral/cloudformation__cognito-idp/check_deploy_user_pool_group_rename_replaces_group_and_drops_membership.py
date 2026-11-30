"""deploy-user-pool-group-rename-replaces-group-and-drops-membership."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-user-pool-group-rename-replaces-group-and-drops-membership"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

_STACK_DEADLINE_S = 420.0


def _template(pool_name: str, group_name: str) -> str:
    """A Lite pool, an admin-auth app client and one named group with a description and precedence."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Directory": {
                "Type": "AWS::Cognito::UserPool",
                "Properties": {
                    "UserPoolName": pool_name,
                    "UserPoolTier": "LITE",
                    "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True},
                },
            },
            "AdminApp": {
                "Type": "AWS::Cognito::UserPoolClient",
                "Properties": {
                    "UserPoolId": {"Ref": "Directory"},
                    "ClientName": "admin-auth",
                    "GenerateSecret": False,
                    "ExplicitAuthFlows": ["ALLOW_ADMIN_USER_PASSWORD_AUTH",
                                          "ALLOW_REFRESH_TOKEN_AUTH"],
                },
            },
            "Editors": {
                "Type": "AWS::Cognito::UserPoolGroup",
                "Properties": {
                    "UserPoolId": {"Ref": "Directory"},
                    "GroupName": group_name,
                    "Description": "editors of the catalogue",
                    "Precedence": 7,
                },
            },
        },
        "Outputs": {
            "PoolId": {"Value": {"Ref": "Directory"}},
            "ClientId": {"Value": {"Ref": "AdminApp"}},
            "GroupRef": {"Value": {"Ref": "Editors"}},
        },
    })


def _settle(cfn, stack_id: str) -> dict:
    """Poll the stack until its status is terminal (not in progress, not awaiting review)."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if not status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_DEADLINE_S}s")
        time.sleep(5)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _drop_user(idp, pool_id: str, username: str) -> None:
    """Delete the user; a pool or user that is already gone counts as deleted."""
    try:
        idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("UserNotFoundException",
                                                 "ResourceNotFoundException"):
            raise


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _id_claims(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    """Sign the user in and return the decoded ID token payload."""
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    payload = auth["IdToken"].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack update that changes a UserPoolGroup's GroupName replaces the group: the old name is
    gone, members are not carried over, and newly issued ID tokens drop the old group claim.
    """
    cfn = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    stack_name = ctx.unique_name("sim2real-xsvc-grpren-")
    pool_name = ctx.unique_name("sim2real-xsvc-grpren-pool-")
    first_name = ctx.unique_name("sim2real-editors-a-")
    second_name = ctx.unique_name("sim2real-editors-b-")
    username = ctx.unique_name("sim2real-member-")
    password = f"Pw-{secrets.token_hex(8)}-9Z"

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(pool_name, first_name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    created = _settle(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}"
    )
    out = _outputs(created)
    pool_id, client_id = out["PoolId"], out["ClientId"]
    assert out["GroupRef"] == first_name, (
        f"Ref of the group should be its GroupName {first_name!r}, got {out['GroupRef']!r}"
    )

    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda p=pool_id, u=username: _drop_user(idp, p, u))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=first_name)
    before = _id_claims(idp, pool_id, client_id, username, password)
    assert before.get("cognito:groups") == [first_name], (
        f"before the rename the ID token should list {[first_name]!r}, "
        f"got {before.get('cognito:groups')!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(pool_name, second_name))
    updated = _settle(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"rename update ended {updated['StackStatus']!r}"
    )
    out = _outputs(updated)
    assert out["GroupRef"] == second_name, (
        f"after the rename Ref should be {second_name!r}, got {out['GroupRef']!r}"
    )
    assert out["PoolId"] == pool_id, "renaming a group must not replace the pool it lives in"

    renamed = idp.get_group(UserPoolId=pool_id, GroupName=second_name)["Group"]
    assert (renamed["Description"], renamed["Precedence"]) == ("editors of the catalogue", 7), (
        f"the replacement group should carry the declared Description and Precedence, got "
        f"{(renamed.get('Description'), renamed.get('Precedence'))!r}"
    )
    assert _refusal(lambda: idp.get_group(UserPoolId=pool_id, GroupName=first_name)) == (
        "ResourceNotFoundException", "Group not found."
    ), "the group under the old name should be deleted by the replacement"

    members = [u["Username"] for u in
               idp.list_users_in_group(UserPoolId=pool_id, GroupName=second_name)["Users"]]
    assert members == [], f"the replacement group should start with no members, got {members!r}"
    joined = [g["GroupName"] for g in
              idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=username)["Groups"]]
    assert joined == [], f"the user should belong to no group after the rename, got {joined!r}"
    after = _id_claims(idp, pool_id, client_id, username, password)
    assert "cognito:groups" not in after, (
        f"a token issued after the rename still carries groups {after.get('cognito:groups')!r}"
    )

    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=second_name)
    rejoined = _id_claims(idp, pool_id, client_id, username, password)
    assert rejoined.get("cognito:groups") == [second_name], (
        f"after joining the renamed group the ID token should list {[second_name]!r}, "
        f"got {rejoined.get('cognito:groups')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
