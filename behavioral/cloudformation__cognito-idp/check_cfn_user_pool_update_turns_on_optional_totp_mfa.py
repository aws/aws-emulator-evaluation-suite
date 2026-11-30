"""cfn-user-pool-update-turns-on-optional-totp-mfa."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-user-pool-update-turns-on-optional-totp-mfa"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]


def _template(pool_name: str, mfa: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
            "UserPoolName": pool_name,
            "UserPoolTags": {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}, **mfa}}},
        "Outputs": {"PoolId": {"Value": {"Ref": "Pool"}}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack update that adds MfaConfiguration OPTIONAL with EnabledMfas SOFTWARE_TOKEN_MFA to an
    MFA-off user pool completes in place, and GetUserPoolMfaConfig then reports optional TOTP MFA."""
    cfn, cog = ctx.client("cloudformation"), ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-behav-cip-mfa-")
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-behav-cip-mfa-"),
                                TemplateBody=_template(pool_name, {}))["StackId"]
    ctx.on_cleanup(lambda _s=stack_id: _delete_stack(cfn, _s))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failure_reasons(cfn, stack_id)!r}"
    pool_id = _outputs(cfn, stack_id)["PoolId"]
    before = cog.get_user_pool_mfa_config(UserPoolId=pool_id)["MfaConfiguration"]
    assert before == "OFF", f"the new pool's MFA is {before!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(
        pool_name, {"MfaConfiguration": "OPTIONAL", "EnabledMfas": ["SOFTWARE_TOKEN_MFA"]}))
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the MFA update ended {status!r}: {_failure_reasons(cfn, stack_id)!r}"
    assert _outputs(cfn, stack_id)["PoolId"] == pool_id, "the MFA update replaced the user pool"
    mfa = cog.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "OPTIONAL", f"MfaConfiguration is {mfa['MfaConfiguration']!r}"
    assert mfa.get("SoftwareTokenMfaConfiguration", {}).get("Enabled") is True, (
        f"software-token MFA is not enabled: {mfa.get('SoftwareTokenMfaConfiguration')!r}")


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
