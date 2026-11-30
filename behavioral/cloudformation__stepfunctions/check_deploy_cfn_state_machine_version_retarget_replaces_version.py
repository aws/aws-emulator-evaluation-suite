"""deploy-cfn-state-machine-version-retarget-replaces-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-state-machine-version-retarget-replaces-version"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "stepfunctions"]


def _labelled(label):
    """A one-state definition whose output names the machine that ran it."""
    return json.dumps(
        {"StartAt": "Mark", "States": {"Mark": {"Type": "Pass", "Result": {"ran": label}, "End": True}}}
    )


_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Target": {"Type": "String", "AllowedValues": ["Left", "Right"]}},
    "Conditions": {"OnLeft": {"Fn::Equals": [{"Ref": "Target"}, "Left"]}},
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
        "Left": {
            "Type": "AWS::StepFunctions::StateMachine",
            "Properties": {
                "DefinitionString": _labelled("left"),
                "RoleArn": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        },
        "Right": {
            "Type": "AWS::StepFunctions::StateMachine",
            "Properties": {
                "DefinitionString": _labelled("right"),
                "RoleArn": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        },
        "Pinned": {
            "Type": "AWS::StepFunctions::StateMachineVersion",
            "Properties": {
                "StateMachineArn": {"Fn::If": ["OnLeft", {"Ref": "Left"}, {"Ref": "Right"}]}
            },
        },
    },
}


def _settle(cfn, stack):
    """Poll the stack until its status is terminal (no *_IN_PROGRESS, REVIEW_IN_PROGRESS included)."""
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(3)
    raise AssertionError(f"stack {stack} still in progress after 600 s")


def _remove_stack(cfn, stack):
    """Delete the stack and wait until it is gone; a failed delete raises."""
    try:
        cfn.delete_stack(StackName=stack)
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
            if status == "DELETE_COMPLETE":
                return
            if status == "DELETE_FAILED":
                raise AssertionError(f"stack {stack} ended DELETE_FAILED")
            time.sleep(3)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in (
            exc.response["Error"].get("Message") or ""
        ):
            return
        raise
    raise AssertionError(f"stack {stack} not deleted after 600 s")


def _physical(cfn, stack, logical):
    return cfn.describe_stack_resource(StackName=stack, LogicalResourceId=logical)[
        "StackResourceDetail"
    ]["PhysicalResourceId"]


def _versions(sfn, machine_arn):
    found, token = set(), None
    while True:
        page = sfn.list_state_machine_versions(
            stateMachineArn=machine_arn, **({"nextToken": token} if token else {})
        )
        found |= {v["stateMachineVersionArn"] for v in page["stateMachineVersions"]}
        token = page.get("nextToken")
        if not token:
            return found


def _run_to_end(sfn, target_arn):
    """Start an execution of ``target_arn`` and poll it to a terminal status."""
    exec_arn = sfn.start_execution(stateMachineArn=target_arn, input="{}")["executionArn"]
    for _ in range(30):
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        time.sleep(1)
    raise AssertionError("execution still RUNNING after 30 polls")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Pointing a stack's state machine version at another machine replaces the version: a new
    version of the second machine runs its definition, and the first machine's version is deleted.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")

    stack = ctx.unique_name("sim2real-xsvc-verstk-")
    body = json.dumps(_TEMPLATE)

    cfn.create_stack(
        StackName=stack,
        TemplateBody=body,
        Parameters=[{"ParameterKey": "Target", "ParameterValue": "Left"}],
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    created = _settle(cfn, stack)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"

    left = _physical(cfn, stack, "Left")
    right = _physical(cfn, stack, "Right")
    first_version = _physical(cfn, stack, "Pinned")
    assert first_version in _versions(sfn, left), "the stack's version is not a version of the first machine"

    cfn.update_stack(
        StackName=stack,
        TemplateBody=body,
        Parameters=[{"ParameterKey": "Target", "ParameterValue": "Right"}],
        Capabilities=["CAPABILITY_IAM"],
    )
    updated = _settle(cfn, stack)
    assert updated == "UPDATE_COMPLETE", f"the retarget update ended {updated!r}"

    second_version = _physical(cfn, stack, "Pinned")
    assert second_version != first_version, "the stack kept the same version after retargeting it"
    assert second_version in _versions(sfn, right), (
        "the replacement version is not listed as a version of the second machine"
    )

    done = _run_to_end(sfn, second_version)
    assert done["status"] == "SUCCEEDED", f"an execution of the new version ended {done['status']!r}"
    assert json.loads(done["output"]) == {"ran": "right"}, (
        f"the new version ran a definition that output {done['output']!r}, expected the second machine's"
    )

    # The first machine's version list may trail the delete by a moment; poll until it is gone.
    for _ in range(10):
        remaining = _versions(sfn, left)
        if first_version not in remaining:
            break
        time.sleep(3)
    assert first_version not in remaining, "the first machine's version survived its replacement"

    try:
        stale = sfn.describe_state_machine(stateMachineArn=first_version)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the replaced version still describes: {stale.get('status')!r}")
    want = ("StateMachineDoesNotExist", f"State Machine Version Does Not Exist: '{first_version}'")
    assert got == want, f"describing the replaced version gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
