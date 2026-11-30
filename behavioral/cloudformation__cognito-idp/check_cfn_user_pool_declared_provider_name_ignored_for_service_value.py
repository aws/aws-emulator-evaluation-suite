"""cfn-user-pool-declared-provider-name-ignored-for-service-value."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-user-pool-declared-provider-name-ignored-for-service-value"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "cognito-idp"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
}


def _await_terminal(cfn, stack_id: str, budget_s: float = 600.0) -> dict:
    """DescribeStacks until a terminal status; raises when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        cur = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if cur["StackStatus"] in _TERMINAL:
            return cur
        if time.monotonic() > stop:
            raise AssertionError(f"stack stuck in {cur['StackStatus']!r} for {budget_s}s")
        time.sleep(5)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete a stack by id and require DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    end = _await_terminal(cfn, stack_id)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {end['StackStatus']!r}")


def _template(pool_name: str, provider_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
            "UserPoolName": pool_name,
            "UserPoolTier": "LITE",
            "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True},
            "ProviderName": provider_name,
            "UserPoolTags": {"sim2real": CHECK},
        }}},
        "Outputs": {
            "PoolId": {"Value": {"Ref": "Pool"}},
            "Issuer": {"Value": {"Fn::GetAtt": ["Pool", "ProviderName"]}},
        },
    })


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A UserPool template that declares the read-only ProviderName still deploys, and Fn::GetAtt
    answers the service's own value, ending in the new pool's id, never the declared one; changing
    only the declared value in an update leaves the pool and its ProviderName untouched."""
    cfn, idp = ctx.client("cloudformation"), ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-upprov-")
    pool_name = f"{stack}-pool"
    first, second = "cognito-idp.example.com/first", "cognito-idp.example.com/second"

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(pool_name, first),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))

    created = _await_terminal(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the template declaring ProviderName ended {created['StackStatus']!r}"
    )
    out = _outputs(created)
    pool_id, issuer = out.get("PoolId"), out.get("Issuer")
    assert pool_id and issuer, f"stack outputs were {sorted(out)!r}"
    assert issuer != first, "Fn::GetAtt ProviderName echoed the template's declared value"
    assert issuer.rsplit("/", 1)[-1] == pool_id, (
        f"Fn::GetAtt ProviderName {issuer!r} does not end in the deployed pool's id"
    )
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool["Name"] == pool_name, f"the deployed pool is named {pool['Name']!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(pool_name, second))
    updated = _await_terminal(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"changing only the declared ProviderName ended {updated['StackStatus']!r}"
    )
    after = _outputs(updated)
    assert (after.get("PoolId"), after.get("Issuer")) == (pool_id, issuer), (
        "the update replaced the pool or moved its ProviderName: "
        f"same id {after.get('PoolId') == pool_id}, ProviderName {after.get('Issuer')!r}"
    )
    still = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert still["Id"] == pool_id, "the original pool is no longer readable by its id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
