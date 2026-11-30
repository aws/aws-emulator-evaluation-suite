"""deploy-cfn-getatt-of-write-only-definition-rejected-while-read-only-arn-resolves."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-getatt-of-write-only-definition-rejected-while-read-only-arn-resolves"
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
_MISSING = "State Machine Does Not Exist: '"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _template(machine: str, read_definition: bool) -> str:
    """A role and a state machine, optionally reading its write-only Definition in an output."""
    outputs = {
        "ByGetAtt": {"Value": {"Fn::GetAtt": ["Flow", "Arn"]}},
        "ByRef": {"Value": {"Ref": "Flow"}},
        "NameAttr": {"Value": {"Fn::GetAtt": ["Flow", "Name"]}},
    }
    if read_definition:
        outputs["Body"] = {"Value": {"Fn::GetAtt": ["Flow", "Definition"]}}
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Runner": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "AssumeRolePolicyDocument": _TRUST,
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "Flow": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine,
                        "RoleArn": {"Fn::GetAtt": ["Runner", "Arn"]},
                        "Definition": {
                            "StartAt": "Echo",
                            "States": {"Echo": {"Type": "Pass", "End": True}},
                        },
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
            },
            "Outputs": outputs,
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
    "axis:rejection",
    "cap:c1",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Fn::GetAtt resolves a state machine's read-only Arn and Name to the deployed machine,
    and a template reading its write-only Definition through GetAtt rolls the stack back.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-stepfunctions-statemachine.html
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:"

    good = ctx.unique_name("sim2real-xsvc-sfnarn-")[:128]
    machine = ctx.unique_name("sim2real-xsvc-sfnarn-sm-")[:80]
    good_id = cfn.create_stack(
        StackName=good,
        TemplateBody=_template(machine, read_definition=False),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, good_id))
    made = _settle(ctx, cfn, good_id)
    assert made["StackStatus"] == "CREATE_COMPLETE", f"control stack ended {made['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in made["Outputs"]}
    assert out["ByGetAtt"] == prefix + machine, (
        "Fn::GetAtt Arn did not resolve to the machine named by StateMachineName"
    )
    assert out["ByRef"] == out["ByGetAtt"], "Ref and Fn::GetAtt Arn of the machine differ"
    assert out["NameAttr"] == machine, f"Fn::GetAtt Name was {out['NameAttr']!r}"
    seen = sfn.describe_state_machine(stateMachineArn=out["ByGetAtt"])
    assert (seen["name"], seen["status"]) == (machine, "ACTIVE"), (
        f"machine behind the GetAtt ARN: {(seen['name'], seen['status'])!r}"
    )
    refused_stack = ctx.unique_name("sim2real-xsvc-sfnarnx-")[:128]
    refused_machine = ctx.unique_name("sim2real-xsvc-sfnarnx-sm-")[:80]
    refused_id = cfn.create_stack(
        StackName=refused_stack,
        TemplateBody=_template(refused_machine, read_definition=True),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, refused_id))
    ended = _settle(ctx, cfn, refused_id)
    assert ended["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a template reading write-only Definition through Fn::GetAtt ended {ended['StackStatus']!r}"
    )
    assert not ended.get("Outputs"), f"the rolled-back stack published outputs: {ended['Outputs']!r}"
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=refused_id)
    events = [e for p in pages for e in p["StackEvents"]]
    trail = [(e["LogicalResourceId"], e["ResourceStatus"]) for e in events]
    assert ("Flow", "DELETE_COMPLETE") in trail, (
        f"the machine was not removed by the rollback; Flow events: "
        f"{[st for lid, st in trail if lid == 'Flow']!r}"
    )
    causes = [
        (e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason", ""))
        for e in events
        if e["ResourceStatus"].endswith("_FAILED") or e["ResourceStatus"] == "ROLLBACK_IN_PROGRESS"
    ]
    assert [(lid, st) for lid, st, _ in causes] == [(refused_stack, "ROLLBACK_IN_PROGRESS")], (
        f"the rollback was not caused by the stack alone: {[(lid, st) for lid, st, _ in causes]!r}"
    )
    reason = causes[0][2]
    assert "Requested attribute Definition" in reason and "readonly property" in reason, (
        f"the rollback reason does not name the unreadable Definition attribute: {reason!r}"
    )
    assert "AWS::StepFunctions::StateMachine" in reason, (
        f"the rollback reason does not name the state machine type: {reason!r}"
    )
    absent_code, absent_text = _outcome(
        lambda: sfn.describe_state_machine(stateMachineArn=prefix + refused_machine)
    )
    assert absent_code == "StateMachineDoesNotExist", (
        f"the refused template's machine answered {absent_code!r}"
    )
    gone_tail = f":{refused_machine}'"
    assert absent_text.startswith(_MISSING) and absent_text.endswith(gone_tail), (
        f"not-found message for the rolled-back machine does not name it: {absent_text!r}"
    )

    _remove_stack(cfn, good_id, 300.0)
    retired_code, retired_text = _outcome(
        lambda: sfn.describe_state_machine(stateMachineArn=prefix + machine)
    )
    assert retired_code == "StateMachineDoesNotExist", (
        f"the control stack's machine answered {retired_code!r} after its stack was deleted"
    )
    assert retired_text.startswith(_MISSING) and retired_text.endswith(f":{machine}'"), (
        f"not-found message for the control stack's machine does not name it: {retired_text!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
