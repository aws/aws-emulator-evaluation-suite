"""deploy-read-only-name-property-ignored-while-state-machine-name-is-applied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-read-only-name-property-ignored-while-state-machine-name-is-applied"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

_FINAL = frozenset(
    {
        "CREATE_COMPLETE",
        "CREATE_FAILED",
        "ROLLBACK_COMPLETE",
        "ROLLBACK_FAILED",
        "DELETE_COMPLETE",
        "DELETE_FAILED",
    }
)


def _stack_body(requested: str) -> str:
    """Two machines given the same string: one as the read-only Name, one as StateMachineName."""
    flow = {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "Result": {"ok": 1}, "End": True}}}
    role = {"Fn::GetAtt": ["MachineRole", "Arn"]}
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
                        },
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "ViaName": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {"Name": requested, "RoleArn": role, "Definition": flow},
                },
                "ViaStateMachineName": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "DependsOn": "ViaName",
                    "Properties": {"StateMachineName": requested, "RoleArn": role, "Definition": flow},
                },
            },
            "Outputs": {
                "IgnoredName": {"Value": {"Fn::GetAtt": ["ViaName", "Name"]}},
                "IgnoredArn": {"Value": {"Ref": "ViaName"}},
                "AppliedName": {"Value": {"Fn::GetAtt": ["ViaStateMachineName", "Name"]}},
                "AppliedArn": {"Value": {"Ref": "ViaStateMachineName"}},
            },
        }
    )


def _until_final(cf, stack_id: str, *, budget_s: float = 600.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _FINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack reads {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    status = _until_final(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _refused_eventually(sfn, arn: str, *, budget_s: float = 120.0) -> tuple[str, str]:
    """(code, message) once DescribeStateMachine refuses ``arn``; a deleted machine may read DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still described, status {status!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Name is read-only on a CloudFormation state machine: a template value for it is ignored and
    the machine gets a generated name, while the same value as StateMachineName becomes the name.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-stepfunctions-statemachine.html
    """
    cf = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    requested = ctx.unique_name("sim2real-xsvc-sfnro")

    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-sfnrostack"),
        TemplateBody=_stack_body(requested),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cf, sid))
    status = _until_final(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"

    out = {
        o["OutputKey"]: o["OutputValue"]
        for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    }
    ignored, applied = out.get("IgnoredName"), out.get("AppliedName")
    assert ignored is not None and re.fullmatch(r"ViaName-[A-Za-z0-9]+", ignored), (
        f"machine given only Name reads {ignored!r}, expected a generated 'ViaName-<suffix>'"
    )
    assert applied == requested, f"StateMachineName machine reads {applied!r}, expected {requested!r}"

    for logical, name in (("ViaName", ignored), ("ViaStateMachineName", applied)):
        arn = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDetail"
        ]["PhysicalResourceId"]
        assert arn.split(":", 6)[5:] == ["stateMachine", name], (
            f"{logical} physical id does not end in stateMachine:{name}"
        )
        described = sfn.describe_state_machine(stateMachineArn=arn)
        assert (described["name"], described["status"]) == (name, "ACTIVE"), (
            f"{logical} described as {(described['name'], described['status'])!r}"
        )

    # The requested string names exactly one machine, the StateMachineName one.
    assert out["AppliedArn"] != out["IgnoredArn"], "both resources resolved to one state machine"

    _drop_stack(cf, stack_id)
    for arn in (out["IgnoredArn"], out["AppliedArn"]):
        got = _refused_eventually(sfn, arn)
        assert got == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{arn}'"), (
            f"after stack delete DescribeStateMachine answered {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
