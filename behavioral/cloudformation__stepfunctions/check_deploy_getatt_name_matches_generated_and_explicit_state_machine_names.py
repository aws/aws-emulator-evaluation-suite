"""deploy-getatt-name-matches-generated-and-explicit-state-machine-names."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-getatt-name-matches-generated-and-explicit-state-machine-names"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

_STACK_DONE = frozenset(
    {
        "CREATE_COMPLETE",
        "CREATE_FAILED",
        "ROLLBACK_COMPLETE",
        "ROLLBACK_FAILED",
        "DELETE_COMPLETE",
        "DELETE_FAILED",
    }
)

# The Pass state copies the context object's view of the running machine into the output.
_DEFINITION = {
    "StartAt": "Echo",
    "States": {
        "Echo": {
            "Type": "Pass",
            "Parameters": {"machineName.$": "$$.StateMachine.Name", "machineId.$": "$$.StateMachine.Id"},
            "End": True,
        }
    },
}


def _template(explicit_name: str) -> str:
    def machine(extra: dict) -> dict:
        props = {"RoleArn": {"Fn::GetAtt": ["RunRole", "Arn"]}, "Definition": _DEFINITION}
        props.update(extra)
        return {"Type": "AWS::StepFunctions::StateMachine", "Properties": props}

    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "RunRole": {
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
            "Unnamed": machine({}),
            "Named": machine({"StateMachineName": explicit_name}),
        },
        "Outputs": {
            "UnnamedName": {"Value": {"Fn::GetAtt": ["Unnamed", "Name"]}},
            "UnnamedArn": {"Value": {"Fn::GetAtt": ["Unnamed", "Arn"]}},
            "UnnamedRef": {"Value": {"Ref": "Unnamed"}},
            "NamedName": {"Value": {"Fn::GetAtt": ["Named", "Name"]}},
            "NamedRef": {"Value": {"Ref": "Named"}},
        },
    }
    return json.dumps(body)


def _wait_stack(cf, stack_id: str, *, budget_s: float = 600.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STACK_DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    status = _wait_stack(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _finished(sfn, execution_arn: str, *, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s}s")
        time.sleep(1)


def _gone(sfn, arn: str, *, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll DescribeStateMachine until it refuses ``arn`` (a deleted machine may show DELETING)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still described, status {status!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """Fn::GetAtt Name returns the name a stack's state machine runs under: the generated one when
    the template names none, the given StateMachineName otherwise, and the ARN ends in it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-stepfunctions-statemachine.html
    """
    cf = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack_name = ctx.unique_name("sim2real-xsvc-sfnname")
    explicit = ctx.unique_name("sim2real-xsvc-sfnnamed")

    stack_id = cf.create_stack(
        StackName=stack_name,
        TemplateBody=_template(explicit),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cf, sid))
    status = _wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"

    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert sorted(out) == ["NamedName", "NamedRef", "UnnamedArn", "UnnamedName", "UnnamedRef"], (
        f"stack outputs {sorted(out)!r}"
    )

    generated = out["UnnamedName"]
    # The guide's form for a name CloudFormation picks: the logical id, a dash, a random suffix.
    assert re.fullmatch(r"Unnamed-[A-Za-z0-9]+", generated), (
        f"generated state machine name {generated!r} is not '<LogicalId>-<suffix>'"
    )
    assert out["UnnamedRef"] == out["UnnamedArn"], (
        f"Ref {out['UnnamedRef']!r} differs from GetAtt Arn {out['UnnamedArn']!r}"
    )
    assert out["NamedName"] == explicit, f"GetAtt Name {out['NamedName']!r}, expected {explicit!r}"

    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Unnamed")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == out["UnnamedRef"], f"physical id {physical!r} vs Ref {out['UnnamedRef']!r}"

    for name, arn in ((generated, out["UnnamedRef"]), (explicit, out["NamedRef"])):
        parts = arn.split(":", 6)
        assert parts[2:6] == ["states", ctx.region, ctx.account, "stateMachine"], (
            f"Ref {arn!r} is not a state machine ARN in this account and Region"
        )
        assert parts[6] == name, f"ARN resource name {parts[6]!r} differs from GetAtt Name {name!r}"
        described = sfn.describe_state_machine(stateMachineArn=arn)
        assert described["name"] == name, f"DescribeStateMachine name {described['name']!r}, expected {name!r}"

        started = sfn.start_execution(stateMachineArn=arn, input="{}")
        done = _finished(sfn, started["executionArn"])
        assert done["status"] == "SUCCEEDED", f"execution of {name!r} ended {done['status']!r}"
        echoed = json.loads(done["output"])
        assert echoed == {"machineName": name, "machineId": arn}, (
            f"context object saw {echoed!r}, expected name {name!r} and its ARN"
        )

    _delete_stack(cf, stack_id)
    code, message = _gone(sfn, out["UnnamedRef"])
    assert (code, message) == (
        "StateMachineDoesNotExist",
        f"State Machine Does Not Exist: '{out['UnnamedRef']}'",
    ), f"after stack delete got {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
