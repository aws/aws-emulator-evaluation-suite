"""deploy-cfn-state-machine-name-change-replaces-and-deletes-old-machine."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-state-machine-name-change-replaces-and-deletes-old-machine"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

#: Caps on polls of asynchronous work; each only stops a poll that would otherwise hang.
_STACK_CAP_S = 600.0
_CHANGE_SET_CAP_S = 180.0
_EXECUTION_CAP_S = 120.0
#: A deleted state machine stays describable as DELETING until Step Functions purges it.
_PURGE_CAP_S = 420.0


def _template(machine_name: str, answer: str) -> str:
    """A role Step Functions may assume and one Pass-only state machine named *machine_name*."""
    definition = {
        "StartAt": "Reply",
        "States": {"Reply": {"Type": "Pass", "Result": {"answer": answer}, "End": True}},
    }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "ExecRole": {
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
                        }
                    },
                },
                "Flow": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine_name,
                        "RoleArn": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                        "Definition": definition,
                    },
                },
            },
            "Outputs": {
                "FlowArn": {"Value": {"Ref": "Flow"}},
                "FlowName": {"Value": {"Fn::GetAtt": ["Flow", "Name"]}},
            },
        }
    )


def _settled_stack(cfn, stack_id: str) -> dict:
    """Poll the stack until it leaves every *_IN_PROGRESS status."""
    deadline = time.monotonic() + _STACK_CAP_S
    pause = 1.0
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_STACK_CAP_S}s")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    stack = _settled_stack(cfn, stack_id)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {stack['StackStatus']!r}")


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _ready_change_set(cfn, change_set_id: str) -> dict:
    """Poll the change set until CloudFormation has computed it."""
    deadline = time.monotonic() + _CHANGE_SET_CAP_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_CHANGE_SET_CAP_S}s")
        time.sleep(3)


def _run_to_end(ctx, sfn, machine_arn: str) -> dict:
    """Start one execution and poll it to a terminal status."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("go-"), input="{}"
    )
    deadline = time.monotonic() + _EXECUTION_CAP_S
    while True:
        ex = sfn.describe_execution(executionArn=started["executionArn"])
        if ex["status"] != "RUNNING":
            return ex
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {_EXECUTION_CAP_S}s")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) *fn* is refused with; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _await_purge(sfn, machine_arn: str) -> tuple[str, str]:
    """Poll DescribeStateMachine until the machine is gone; return the refusal it ends with."""
    deadline = time.monotonic() + _PURGE_CAP_S
    pause = 1.0
    while True:
        try:
            described = sfn.describe_state_machine(stateMachineArn=machine_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the replaced machine is still {described.get('status')!r} after {_PURGE_CAP_S}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:data-plane",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """StateMachineName is create-only: renaming it in a stack replaces the state machine.

    The change set flags the rename as a replacement, the new machine runs, the old one is deleted.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack_name = ctx.unique_name("sim2real-xsvc-smrename-")
    old_name = ctx.unique_name("sim2real-xsvc-smold-")
    new_name = ctx.unique_name("sim2real-xsvc-smnew-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(old_name, "before"),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    created = _settled_stack(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    old_arn = _outputs(created)["FlowArn"]
    assert old_arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{old_name}", (
        f"Ref of the state machine is not its ARN for {old_name!r}: {old_arn!r}"
    )
    first = _run_to_end(ctx, sfn, old_arn)
    assert (first["status"], json.loads(first.get("output", "null"))) == (
        "SUCCEEDED",
        {"answer": "before"},
    ), f"the first machine's execution: {first['status']!r} {first.get('output')!r}"

    # A change set reports what the update will do before anything is changed.
    cs_id = cfn.create_change_set(
        StackName=stack_id,
        ChangeSetName=ctx.unique_name("rename-"),
        TemplateBody=_template(new_name, "after"),
        Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cs = _ready_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    plan = {
        c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
        for c in cs["Changes"]
        if c["Type"] == "Resource"
    }
    assert sorted(plan) == ["Flow"], f"the rename must touch only the machine, plan: {sorted(plan)!r}"
    flow = plan["Flow"]
    assert (flow["Action"], flow["Replacement"], flow["PhysicalResourceId"]) == (
        "Modify",
        "True",
        old_arn,
    ), f"the rename's planned change: {flow!r}"
    recreation = {
        d["Target"]["Name"]: d["Target"].get("RequiresRecreation")
        for d in flow["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }
    assert recreation.get("StateMachineName") == "Always", (
        f"StateMachineName must always force recreation, details: {recreation!r}"
    )

    cfn.execute_change_set(ChangeSetName=cs_id)
    updated = _settled_stack(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"stack update ended {updated['StackStatus']!r}: {updated.get('StackStatusReason')!r}"
    )
    outputs = _outputs(updated)
    new_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{new_name}"
    assert (outputs["FlowArn"], outputs["FlowName"]) == (new_arn, new_name), (
        f"after the rename Ref/GetAtt Name must name the new machine {new_name!r}: {outputs!r}"
    )
    second = _run_to_end(ctx, sfn, new_arn)
    assert (second["status"], json.loads(second.get("output", "null"))) == (
        "SUCCEEDED",
        {"answer": "after"},
    ), f"the replacement machine's execution: {second['status']!r} {second.get('output')!r}"

    gone = _await_purge(sfn, old_arn)
    assert gone == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{old_arn}'"), (
        f"the replaced machine must be deleted, DescribeStateMachine answered {gone!r}"
    )
    refused = _refusal(
        lambda: sfn.start_execution(stateMachineArn=old_arn, name=ctx.unique_name("late-"))
    )
    assert refused == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{old_arn}'"), (
        f"starting the replaced machine must be refused, got {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
