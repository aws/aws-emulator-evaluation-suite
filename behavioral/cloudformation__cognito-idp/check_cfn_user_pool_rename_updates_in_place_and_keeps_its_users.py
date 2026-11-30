"""cfn-user-pool-rename-updates-in-place-and-keeps-its-users."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-user-pool-rename-updates-in-place-and-keeps-its-users"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"


def _template(pool_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
            "UserPoolName": pool_name,
            "UserPoolTags": {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}}}},
        "Outputs": {"PoolId": {"Value": {"Ref": "Pool"}}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Changing UserPoolName in a stack update keeps the same user pool: the Ref is unchanged,
    DescribeUserPool reports the new name, and a user created before the update still signs in."""
    cfn, cog = ctx.client("cloudformation"), ctx.client("cognito-idp")
    stack_name = ctx.unique_name("sim2real-behav-cip-rename-")
    first_name = ctx.unique_name("sim2real-behav-cip-pool-")
    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=_template(first_name))["StackId"]
    ctx.on_cleanup(lambda _s=stack_id: _delete_stack(cfn, _s))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failure_reasons(cfn, stack_id)!r}"
    pool_id = _outputs(cfn, stack_id)["PoolId"]

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-cip-client-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: _delete_client(cog, _p, _c))
    username = ctx.unique_name("sim2real-behav-cip-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD, Permanent=True)

    second_name = first_name + "-renamed"
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(second_name))
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}: {_failure_reasons(cfn, stack_id)!r}"
    after = _outputs(cfn, stack_id)["PoolId"]
    assert after == pool_id, f"the rename replaced the user pool: Ref {pool_id!r} became {after!r}"
    described = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert described["Name"] == second_name, f"the pool is named {described['Name']!r} after the update"
    result = cog.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": PASSWORD})
    assert result.get("AuthenticationResult", {}).get("AccessToken"), (
        f"the user created before the rename no longer signs in: {result!r}")


def _delete_client(cog, pool_id: str, client_id: str) -> None:
    from botocore.exceptions import ClientError
    try:
        cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_stack(cfn, stack_id: str, timeout_s: float = 600.0) -> str:
    """Poll the stack to a terminal (non IN_PROGRESS) status and return it."""
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(3)
    raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s}s")


def _outputs(cfn, stack_id: str) -> dict:
    stacks = cfn.describe_stacks(StackName=stack_id)["Stacks"]
    return {o["OutputKey"]: o.get("OutputValue") for o in stacks[0].get("Outputs", [])}


def _failure_reasons(cfn, stack_id: str) -> list:
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
            if e["ResourceStatus"].endswith("_FAILED")]


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _wait_stack(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise RuntimeError(f"stack {stack_id} ended {status!r} on delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
