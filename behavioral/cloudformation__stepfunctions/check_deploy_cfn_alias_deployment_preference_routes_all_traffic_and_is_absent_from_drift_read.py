"""deploy-cfn-alias-deployment-preference-routes-all-traffic-and-is-absent-from-drift-read."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-alias-deployment-preference-routes-all-traffic-and-is-absent-from-drift-read"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

_SETTLED = {
    "CREATE_COMPLETE",
    "CREATE_FAILED",
    "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED",
    "DELETE_COMPLETE",
    "DELETE_FAILED",
}


def _template(machine: str, alias: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Runner": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Service": "states.amazonaws.com"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        },
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "Flow": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine,
                        "RoleArn": {"Fn::GetAtt": ["Runner", "Arn"]},
                        "Definition": {
                            "StartAt": "Grade",
                            "States": {
                                "Grade": {"Type": "Pass", "Result": {"tier": "gold"}, "End": True}
                            },
                        },
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "FirstCut": {
                    "Type": "AWS::StepFunctions::StateMachineVersion",
                    "Properties": {"StateMachineArn": {"Ref": "Flow"}, "Description": "first cut"},
                },
                "Live": {
                    "Type": "AWS::StepFunctions::StateMachineAlias",
                    "Properties": {
                        "Name": alias,
                        "DeploymentPreference": {
                            "StateMachineVersionArn": {"Ref": "FirstCut"},
                            "Type": "ALL_AT_ONCE",
                        },
                    },
                },
            },
            "Outputs": {
                "AliasArn": {"Value": {"Ref": "Live"}},
                "VersionArn": {"Value": {"Ref": "FirstCut"}},
            },
        }
    )


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settle(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until it reaches a settled status, within the check's remaining time."""
    budget = _budget_s(ctx, 600.0, 90.0)
    end = time.monotonic() + budget
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _SETTLED:
            return stack
        if time.monotonic() > end:
            if budget < 600.0:
                raise TimeoutError(
                    f"stack still {stack['StackStatus']!r} after {budget:.0f}s"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget:.0f}s")
        time.sleep(2)


def _finished(ctx, sfn, execution_arn: str) -> dict:
    """Poll the execution until it leaves RUNNING, within the check's remaining time."""
    budget = _budget_s(ctx, 300.0, 90.0)
    end = time.monotonic() + budget
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > end:
            if budget < 300.0:
                raise TimeoutError(
                    f"execution still RUNNING after {budget:.0f}s"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(1)


def _remove_stack(cfn, stack_id: str, wait_s: float = 50.0) -> None:
    """Delete the stack unless it is already gone; a DELETE_FAILED stack raises."""
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError("stack delete ended DELETE_FAILED")
        time.sleep(2)
    raise AssertionError(f"stack not deleted within {wait_s:.0f}s")


def _outcome(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An alias deployed with an ALL_AT_ONCE DeploymentPreference sends every execution to the
    named version, while CloudFormation's read of the alias omits the write-only preference.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-stepfunctions-statemachinealias-deploymentpreference.html
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")

    stack = ctx.unique_name("sim2real-xsvc-sfnalias-")[:128]
    machine = ctx.unique_name("sim2real-xsvc-sfnalias-sm-")[:80]
    alias = ctx.unique_name("live-")[:80]

    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(machine, alias),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))

    made = _settle(ctx, cfn, stack_id)
    assert made["StackStatus"] == "CREATE_COMPLETE", f"stack ended {made['StackStatus']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in made["Outputs"]}
    alias_arn, version_arn = outputs["AliasArn"], outputs["VersionArn"]
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine}"
    assert alias_arn == f"{machine_arn}:{alias}", f"alias Ref has shape {alias_arn.split(':')[:6]!r}"
    assert version_arn.startswith(f"{machine_arn}:"), "version Ref is not a version of the machine"

    described = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    assert described["routingConfiguration"] == [
        {"stateMachineVersionArn": version_arn, "weight": 100}
    ], f"alias routing was {described['routingConfiguration']!r}"

    run_arn = sfn.start_execution(stateMachineArn=alias_arn)["executionArn"]
    done = _finished(ctx, sfn, run_arn)
    assert done["status"] == "SUCCEEDED", f"execution through the alias ended {done['status']!r}"
    assert done.get("stateMachineVersionArn") == version_arn, (
        "execution through the alias did not run the version its DeploymentPreference named"
    )
    assert done.get("stateMachineAliasArn") == alias_arn, "execution does not name its alias"
    assert json.loads(done["output"]) == {"tier": "gold"}, f"output was {done['output']!r}"

    detection = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Live")
    drift = detection["StackResourceDrift"]
    actual = json.loads(drift["ActualProperties"])
    expected = json.loads(drift["ExpectedProperties"])
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"alias drift status {drift['StackResourceDriftStatus']!r}, actual={sorted(actual)!r}"
    )
    assert "DeploymentPreference" not in actual, (
        f"the alias read back carried DeploymentPreference: {sorted(actual)!r}"
    )
    assert "DeploymentPreference" not in expected, (
        f"expected properties kept the write-only DeploymentPreference: {sorted(expected)!r}"
    )
    assert actual == expected == {"Name": alias}, (
        f"alias drift read: actual {sorted(actual)!r}, expected {sorted(expected)!r}"
    )

    _remove_stack(cfn, stack_id, 300.0)
    gone_code, gone_text = _outcome(
        lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    )
    assert gone_code == "ResourceNotFound", f"alias after stack delete refused with {gone_code!r}"
    assert gone_text.startswith("Resource not found: '") and gone_text.endswith(f":{alias}'"), (
        f"not-found message for the deleted alias does not name it: {gone_text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
