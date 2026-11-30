"""cfn-user-pool-client-moved-to-another-pool-is-replaced."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-user-pool-client-moved-to-another-pool-is-replaced"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]


def _template(pool_id: str, client_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Client": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
            "UserPoolId": pool_id, "ClientName": client_name}}},
        "Outputs": {"ClientId": {"Value": {"Ref": "Client"}}},
    })


def _error(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::Cognito::UserPoolClient's UserPoolId replaces the client: the update
    completes, the new client lives in the target pool, and the old client is gone from the source."""
    cfn, cog = ctx.client("cloudformation"), ctx.client("cognito-idp")
    pools = []
    for label in ("a", "b"):
        pid = cog.create_user_pool(
            PoolName=ctx.unique_name(f"sim2real-behav-cip-move-{label}-"),
            UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"},
        )["UserPool"]["Id"]
        ctx.on_cleanup(lambda _p=pid: cog.delete_user_pool(UserPoolId=_p))
        pools.append(pid)
    source, target = pools
    client_name = ctx.unique_name("sim2real-behav-cip-client-")
    stack_name = ctx.unique_name("sim2real-behav-cip-move-")
    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=_template(source, client_name))["StackId"]
    ctx.on_cleanup(lambda _s=stack_id: _delete_stack(cfn, _s))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failure_reasons(cfn, stack_id)!r}"
    old_id = _outputs(cfn, stack_id)["ClientId"]

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(target, client_name))
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the move ended {status!r}: {_failure_reasons(cfn, stack_id)!r}"
    new_id = _outputs(cfn, stack_id)["ClientId"]
    assert new_id != old_id, f"the moved client kept its id {old_id!r}"
    moved = cog.describe_user_pool_client(UserPoolId=target, ClientId=new_id)["UserPoolClient"]
    assert moved["ClientName"] == client_name, f"the target pool's client is named {moved['ClientName']!r}"
    gone = _error(lambda: cog.describe_user_pool_client(UserPoolId=source, ClientId=old_id))
    assert gone == ("ResourceNotFoundException", "User pool client does not exist."), (
        f"the replaced client in the source pool answered {gone!r}")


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
