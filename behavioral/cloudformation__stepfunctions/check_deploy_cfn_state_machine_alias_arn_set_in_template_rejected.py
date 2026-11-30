"""deploy-cfn-state-machine-alias-arn-set-in-template-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-state-machine-alias-arn-set-in-template-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

#: Caps on polls of asynchronous work; each only stops a poll that would otherwise hang.
_STACK_CAP_S = 600.0
_CHANGE_SET_CAP_S = 180.0
_EXECUTION_CAP_S = 120.0


def _template(machine_name: str, alias_name: str, forced_arn: str | None) -> str:
    """A machine, its first version and an alias; *forced_arn* is written into the alias's Arn."""
    alias_props: dict = {
        "Name": alias_name,
        "RoutingConfiguration": [{"StateMachineVersionArn": {"Ref": "Release"}, "Weight": 100}],
    }
    if forced_arn is not None:
        alias_props["Arn"] = forced_arn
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
                        }
                    },
                },
                "Flow": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine_name,
                        "RoleArn": {"Fn::GetAtt": ["Runner", "Arn"]},
                        "Definition": {
                            "StartAt": "Done",
                            "States": {"Done": {"Type": "Succeed"}},
                        },
                    },
                },
                "Release": {
                    "Type": "AWS::StepFunctions::StateMachineVersion",
                    "Properties": {"StateMachineArn": {"Ref": "Flow"}},
                },
                "Prod": {"Type": "AWS::StepFunctions::StateMachineAlias", "Properties": alias_props},
            },
            "Outputs": {
                "FlowArn": {"Value": {"Ref": "Flow"}},
                "ReleaseArn": {"Value": {"Ref": "Release"}},
                "ProdRef": {"Value": {"Ref": "Prod"}},
                "ProdArn": {"Value": {"Fn::GetAtt": ["Prod", "Arn"]}},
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


def _events_since(cfn, stack_id: str, since) -> list[dict]:
    """The stack's events at or after *since*, oldest first."""
    events = [
        e
        for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
        for e in page["StackEvents"]
        if e["Timestamp"] >= since
    ]
    return sorted(events, key=lambda e: e["Timestamp"])


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) *fn* is refused with; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _status_through(ctx, sfn, alias_arn: str) -> tuple[str, str | None]:
    """Run once through *alias_arn*; return (terminal status, the alias the execution records)."""
    started = sfn.start_execution(stateMachineArn=alias_arn, name=ctx.unique_name("via-"))
    deadline = time.monotonic() + _EXECUTION_CAP_S
    while True:
        ex = sfn.describe_execution(executionArn=started["executionArn"])
        if ex["status"] != "RUNNING":
            return ex["status"], ex.get("stateMachineAliasArn")
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {_EXECUTION_CAP_S}s")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A state machine alias's Arn is read-only: the service sets it and Fn::GetAtt reads it.

    A template that writes the Arn property is refused and the alias keeps its service-set ARN.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack_name = ctx.unique_name("sim2real-xsvc-aliasro-")
    machine_name = ctx.unique_name("sim2real-xsvc-aliasro-sm-")
    alias_name = "prod"

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(machine_name, alias_name, None),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    created = _settled_stack(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    outputs = _outputs(created)
    alias_arn = f"{outputs['FlowArn']}:{alias_name}"
    assert (outputs["ProdArn"], outputs["ProdRef"]) == (alias_arn, alias_arn), (
        f"GetAtt Arn and Ref of the alias must be the service's alias ARN: {outputs!r}"
    )
    described = sfn.describe_state_machine_alias(stateMachineAliasArn=outputs["ProdArn"])
    assert described["name"] == alias_name, f"the alias GetAtt names: {described['name']!r}"
    ran = _status_through(ctx, sfn, outputs["ProdArn"])
    assert ran == ("SUCCEEDED", alias_arn), f"an execution through the GetAtt ARN: {ran!r}"

    # The only change is a value written into the read-only Arn property.
    forged = f"{outputs['FlowArn']}:forged"
    cs_id = cfn.create_change_set(
        StackName=stack_id,
        ChangeSetName=ctx.unique_name("forge-"),
        TemplateBody=_template(machine_name, alias_name, forged),
        Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cs = _computed(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    plan = [
        (
            c["ResourceChange"]["LogicalResourceId"],
            c["ResourceChange"]["Action"],
            c["ResourceChange"]["Replacement"],
            [(d["Target"]["Name"], d["Target"].get("RequiresRecreation")) for d in c["ResourceChange"]["Details"]],
        )
        for c in cs["Changes"]
    ]
    assert plan == [("Prod", "Modify", "False", [("Arn", "Never")])], (
        f"the forged Arn is planned as an in-place alias change: {plan!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    settled = _settled_stack(cfn, stack_id)
    prod_events = [
        (e["ResourceStatus"], e.get("ResourceStatusReason"))
        for e in _events_since(cfn, stack_id, cs["CreationTime"])
        if e["LogicalResourceId"] == "Prod"
    ]
    assert settled["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"writing the read-only Arn: stack {settled['StackStatus']!r}, alias events {prod_events!r}"
    )
    assert "UPDATE_FAILED" in [status for status, _ in prod_events], (
        f"the alias update must be the refused step, its events were {prod_events!r}"
    )

    # The refusal left the alias as the service set it, and it still routes.
    kept = _outputs(settled)
    assert (kept["ProdArn"], kept["ProdRef"]) == (alias_arn, alias_arn), (
        f"after the rollback the alias outputs changed: {kept!r}"
    )
    forged_read = _refusal(lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=forged))
    assert forged_read == ("ResourceNotFound", f"Resource not found: '{forged}'"), (
        f"no alias may exist at the forged ARN, DescribeStateMachineAlias answered {forged_read!r}"
    )
    again = _status_through(ctx, sfn, alias_arn)
    assert again == ("SUCCEEDED", alias_arn), f"the alias after the refused update: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
