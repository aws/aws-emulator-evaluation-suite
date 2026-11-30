"""deploy-cfn-state-machine-alias-rename-replaces-alias-and-routes-new-arn."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-state-machine-alias-rename-replaces-alias-and-routes-new-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

#: Caps on polls of asynchronous work; each only stops a poll that would otherwise hang.
_STACK_CAP_S = 600.0
_CHANGE_SET_CAP_S = 180.0
_EXECUTION_CAP_S = 120.0


def _template(machine_name: str, alias_name: str) -> str:
    """A Pass-only machine, one published version and an alias sending all traffic to it."""
    definition = {
        "StartAt": "Echo",
        "States": {"Echo": {"Type": "Pass", "Result": {"via": "alias"}, "End": True}},
    }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "MachineRole": {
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
                "Machine": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine_name,
                        "RoleArn": {"Fn::GetAtt": ["MachineRole", "Arn"]},
                        "Definition": definition,
                    },
                },
                "Published": {
                    "Type": "AWS::StepFunctions::StateMachineVersion",
                    "Properties": {"StateMachineArn": {"Ref": "Machine"}},
                },
                "Live": {
                    "Type": "AWS::StepFunctions::StateMachineAlias",
                    "Properties": {
                        "Name": alias_name,
                        "RoutingConfiguration": [
                            {"StateMachineVersionArn": {"Ref": "Published"}, "Weight": 100}
                        ],
                    },
                },
            },
            "Outputs": {
                "MachineArn": {"Value": {"Ref": "Machine"}},
                "VersionArn": {"Value": {"Ref": "Published"}},
                "AliasArn": {"Value": {"Ref": "Live"}},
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


def _computed(cfn, change_set_id: str) -> dict:
    """Poll the change set until CloudFormation has computed it."""
    deadline = time.monotonic() + _CHANGE_SET_CAP_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_CHANGE_SET_CAP_S}s")
        time.sleep(3)


def _execute_via(ctx, sfn, target_arn: str) -> dict:
    """Start one execution through *target_arn* and poll it to a terminal status."""
    started = sfn.start_execution(
        stateMachineArn=target_arn, name=ctx.unique_name("hop-"), input="{}"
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


def _alias_arns(sfn, machine_arn: str) -> list[str]:
    """Every alias ARN of *machine_arn*, following nextToken."""
    arns: list[str] = []
    kwargs = {"stateMachineArn": machine_arn}
    while True:
        page = sfn.list_state_machine_aliases(**kwargs)
        arns.extend(a["stateMachineAliasArn"] for a in page["stateMachineAliases"])
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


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
    """A state machine alias's Name is create-only: renaming it in a stack replaces the alias.

    The new alias ARN routes executions to the same version; the old alias ARN is gone.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack_name = ctx.unique_name("sim2real-xsvc-aliasrn-")
    machine_name = ctx.unique_name("sim2real-xsvc-aliasrn-sm-")
    old_alias, new_alias = "blue", "green"

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(machine_name, old_alias),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    created = _settled_stack(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    before = _outputs(created)
    machine_arn, version_arn = before["MachineArn"], before["VersionArn"]
    old_alias_arn = f"{machine_arn}:{old_alias}"
    assert (version_arn, before["AliasArn"]) == (f"{machine_arn}:1", old_alias_arn), (
        f"the first version and the alias must hang off the machine ARN: {before!r}"
    )

    cs_id = cfn.create_change_set(
        StackName=stack_id,
        ChangeSetName=ctx.unique_name("alias-rename-"),
        TemplateBody=_template(machine_name, new_alias),
        Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cs = _computed(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    plan = {
        c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
        for c in cs["Changes"]
        if c["Type"] == "Resource"
    }
    assert sorted(plan) == ["Live"], f"the rename must touch only the alias, plan: {sorted(plan)!r}"
    live = plan["Live"]
    assert (live["Action"], live["Replacement"], live["PhysicalResourceId"]) == (
        "Modify",
        "True",
        old_alias_arn,
    ), f"the alias rename's planned change: {live!r}"
    recreation = {
        d["Target"]["Name"]: d["Target"].get("RequiresRecreation")
        for d in live["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }
    assert recreation == {"Name": "Always"}, f"Name must always force recreation: {recreation!r}"

    cfn.execute_change_set(ChangeSetName=cs_id)
    updated = _settled_stack(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"stack update ended {updated['StackStatus']!r}: {updated.get('StackStatusReason')!r}"
    )
    after = _outputs(updated)
    new_alias_arn = f"{machine_arn}:{new_alias}"
    assert (after["MachineArn"], after["VersionArn"], after["AliasArn"]) == (
        machine_arn,
        version_arn,
        new_alias_arn,
    ), f"only the alias may change on a rename: {after!r}"

    described = sfn.describe_state_machine_alias(stateMachineAliasArn=new_alias_arn)
    assert (described["name"], described["routingConfiguration"]) == (
        new_alias,
        [{"stateMachineVersionArn": version_arn, "weight": 100}],
    ), f"the renamed alias: {described['name']!r} {described['routingConfiguration']!r}"

    ex = _execute_via(ctx, sfn, new_alias_arn)
    assert (
        ex["status"],
        ex.get("stateMachineAliasArn"),
        ex.get("stateMachineVersionArn"),
        json.loads(ex.get("output", "null")),
    ) == ("SUCCEEDED", new_alias_arn, version_arn, {"via": "alias"}), (
        f"an execution through the renamed alias: {ex['status']!r} "
        f"alias={ex.get('stateMachineAliasArn')!r} version={ex.get('stateMachineVersionArn')!r} "
        f"output={ex.get('output')!r}"
    )

    gone = _refusal(lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=old_alias_arn))
    assert gone == ("ResourceNotFound", f"Resource not found: '{old_alias_arn}'"), (
        f"the replaced alias must be deleted, DescribeStateMachineAlias answered {gone!r}"
    )
    refused = _refusal(
        lambda: sfn.start_execution(stateMachineArn=old_alias_arn, name=ctx.unique_name("old-"))
    )
    assert refused == (
        "StateMachineDoesNotExist",
        f"State Machine Alias Does Not Exist: '{old_alias_arn}'",
    ), (
        f"starting through the replaced alias must be refused, got {refused!r}"
    )
    listed = _alias_arns(sfn, machine_arn)
    assert listed == [new_alias_arn], f"the machine's aliases after the rename: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
