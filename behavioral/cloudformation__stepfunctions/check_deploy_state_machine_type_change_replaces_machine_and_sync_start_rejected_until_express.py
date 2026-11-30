"""deploy-state-machine-type-change-replaces-machine-and-sync-start-rejected-until-express."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-state-machine-type-change-replaces-machine-and-sync-start-rejected-until-express"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_TYPE_REFUSAL = ("StateMachineTypeNotSupported",
                 "This operation is not supported by this type of state machine")
_NOT_FOUND = "StateMachineDoesNotExist"
_RESULT = {"route": "replacement"}

#: No StateMachineName, so CloudFormation names each physical machine and may replace it.
_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"MachineType": {"Type": "String", "AllowedValues": ["STANDARD", "EXPRESS"]}},
    "Resources": {
        "MachineRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow",
                                   "Principal": {"Service": "states.amazonaws.com"},
                                   "Action": "sts:AssumeRole"}],
                },
                "Tags": _STACK_TAGS,
            },
        },
        "Machine": {
            "Type": "AWS::StepFunctions::StateMachine",
            "Properties": {
                "StateMachineType": {"Ref": "MachineType"},
                "RoleArn": {"Fn::GetAtt": ["MachineRole", "Arn"]},
                "DefinitionString": json.dumps({
                    "StartAt": "Answer",
                    "States": {"Answer": {"Type": "Pass", "Result": _RESULT, "End": True}},
                }),
                "Tags": _STACK_TAGS,
            },
        },
    },
})


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled(cfn, stack: str, cap_s: float = 600.0) -> str:
    """The stack's status once no operation is in progress on it."""
    deadline = time.monotonic() + cap_s
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {cap_s} s")
        time.sleep(5)


def _delete_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            # CloudFormation answers a deleted stack name with ValidationError "... does not exist".
            err = exc.response["Error"]
            if err["Code"] == "ValidationError" and "does not exist" in err.get("Message", ""):
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended {status!r}")
        time.sleep(5)


def _machine_arn(cfn, stack: str) -> str:
    res = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Machine")
    return res["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Changing StateMachineType replaces the machine: the change set says so, the old ARN is
    deleted, and StartSyncExecution, refused on the STANDARD machine, runs on the EXPRESS one.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack = ctx.unique_name("sim2real-xsvc-smtype-")

    cfn.create_stack(StackName=stack, TemplateBody=_TEMPLATE, Capabilities=["CAPABILITY_IAM"],
                     Parameters=[{"ParameterKey": "MachineType", "ParameterValue": "STANDARD"}],
                     Tags=_STACK_TAGS)
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    status = _settled(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    first = _machine_arn(cfn, stack)
    described = sfn.describe_state_machine(stateMachineArn=first)
    assert described["type"] == "STANDARD", f"first machine type is {described['type']!r}"
    refused = _refusal(lambda: sfn.start_sync_execution(stateMachineArn=first, input="{}"))
    assert refused == _TYPE_REFUSAL, f"StartSyncExecution on the STANDARD machine: {refused!r}"
    control = sfn.start_execution(stateMachineArn=first, input="{}")
    assert control["executionArn"].startswith(first.replace(":stateMachine:", ":execution:")), (
        "StartExecution on the STANDARD machine returned an execution of another machine"
    )

    change_set = ctx.unique_name("sim2real-xsvc-smtype-cs-")
    cfn.create_change_set(StackName=stack, ChangeSetName=change_set, UsePreviousTemplate=True,
                          Capabilities=["CAPABILITY_IAM"], ChangeSetType="UPDATE",
                          Parameters=[{"ParameterKey": "MachineType",
                                       "ParameterValue": "EXPRESS"}])
    deadline = time.monotonic() + 300
    while True:
        cs = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 300 s")
        time.sleep(3)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"]}
    assert set(changes) == {"Machine"}, f"the change set touches {sorted(changes)}, not Machine"
    machine_change = changes["Machine"]
    assert (machine_change["Action"], machine_change["Replacement"]) == ("Modify", "True"), (
        f"the type change is planned as {machine_change['Action']!r} with Replacement "
        f"{machine_change['Replacement']!r}, expected Modify with Replacement True"
    )

    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    status = _settled(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}"

    second = _machine_arn(cfn, stack)
    assert second != first, "the stack still tracks the original machine after the type change"
    replacement = sfn.describe_state_machine(stateMachineArn=second)
    assert replacement["type"] == "EXPRESS", f"replacement type is {replacement['type']!r}"
    synced = sfn.start_sync_execution(stateMachineArn=second, input="{}")
    assert synced["status"] == "SUCCEEDED", f"StartSyncExecution on EXPRESS ended {synced['status']!r}"
    assert json.loads(synced["output"]) == _RESULT, (
        f"the EXPRESS machine returned {synced['output']!r}, expected {json.dumps(_RESULT)!r}"
    )

    deadline = time.monotonic() + 300
    while True:
        # The replaced machine is deleted asynchronously and may read DELETING first.
        try:
            old_status = sfn.describe_state_machine(stateMachineArn=first).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the replaced machine is still {old_status!r} after 300 s")
        time.sleep(5)
    assert gone == (_NOT_FOUND, f"State Machine Does Not Exist: '{first}'"), (
        f"describe of the replaced machine answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
