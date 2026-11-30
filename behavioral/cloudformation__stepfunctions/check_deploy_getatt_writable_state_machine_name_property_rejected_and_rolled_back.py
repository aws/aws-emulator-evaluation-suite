"""deploy-getatt-writable-state-machine-name-property-rejected-and-rolled-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-getatt-writable-state-machine-name-property-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

_SETTLED = frozenset(
    {
        "CREATE_COMPLETE",
        "CREATE_FAILED",
        "ROLLBACK_COMPLETE",
        "ROLLBACK_FAILED",
        "DELETE_COMPLETE",
        "DELETE_FAILED",
    }
)


def _body(machine_name: str, attribute: str) -> str:
    """One role and one named state machine; the only output reads ``attribute`` of the machine."""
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
                        },
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                },
                "Flow": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine_name,
                        "RoleArn": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                        "DefinitionString": json.dumps(
                            {"StartAt": "Done", "States": {"Done": {"Type": "Succeed"}}}
                        ),
                    },
                },
            },
            "Outputs": {"Read": {"Value": {"Fn::GetAtt": ["Flow", attribute]}}},
        }
    )


def _settle(cf, stack_id: str, *, budget_s: float = 600.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack status {status!r} after {budget_s}s")
        time.sleep(2)


def _remove(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _launch(ctx, cf, machine_name: str, attribute: str) -> str:
    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-sfnatt"),
        TemplateBody=_body(machine_name, attribute),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove(cf, sid))
    return stack_id


def _no_machine(sfn, arn: str, *, budget_s: float = 120.0) -> tuple[str, str]:
    """(code, message) once DescribeStateMachine refuses ``arn``; a removed machine may first read DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described after rollback, status {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt reads only a state machine's read-only attributes: asking for the writable
    StateMachineName fails the stack, which rolls back and removes the machine, while GetAtt Name works.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-stepfunctions-statemachine.html
    """
    cf = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")

    # Legal neighbour first: the read-only Name attribute resolves to the machine's name.
    kept = ctx.unique_name("sim2real-xsvc-sfnkeep")
    good_id = _launch(ctx, cf, kept, "Name")
    good_status = _settle(cf, good_id)
    assert good_status == "CREATE_COMPLETE", f"GetAtt Name stack ended {good_status!r}"
    outputs = cf.describe_stacks(StackName=good_id)["Stacks"][0].get("Outputs", [])
    assert [(o["OutputKey"], o["OutputValue"]) for o in outputs] == [("Read", kept)], (
        f"GetAtt Name outputs {outputs!r}, expected Read={kept!r}"
    )
    kept_arn = cf.describe_stack_resource(StackName=good_id, LogicalResourceId="Flow")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert sfn.describe_state_machine(stateMachineArn=kept_arn)["name"] == kept, (
        f"state machine behind {kept!r} answered another name"
    )

    # The one change: the output reads the writable StateMachineName property instead.
    dropped = ctx.unique_name("sim2real-xsvc-sfndrop")
    bad_id = _launch(ctx, cf, dropped, "StateMachineName")
    bad_status = _settle(cf, bad_id)
    assert bad_status == "ROLLBACK_COMPLETE", f"GetAtt StateMachineName stack ended {bad_status!r}"
    bad_stack = cf.describe_stacks(StackName=bad_id)["Stacks"][0]
    assert "Outputs" not in bad_stack, f"rolled-back stack still carries outputs {bad_stack['Outputs']!r}"

    events = cf.describe_stack_events(StackName=bad_id)["StackEvents"]
    flow = [e for e in events if e["LogicalResourceId"] == "Flow"]
    assert flow and flow[0]["ResourceStatus"] == "DELETE_COMPLETE", (
        f"latest Flow event {flow[0]['ResourceStatus'] if flow else None!r}, expected DELETE_COMPLETE"
    )
    created = sorted({e.get("PhysicalResourceId", "") for e in flow if e["ResourceStatus"] == "CREATE_COMPLETE"})
    assert len(created) == 1 and created[0].endswith(f":stateMachine:{dropped}"), (
        f"Flow was created as {len(created)} physical id(s) {created!r}"
    )
    rolled_arn = created[0]
    assert _no_machine(sfn, rolled_arn) == (
        "StateMachineDoesNotExist",
        f"State Machine Does Not Exist: '{rolled_arn}'",
    ), "the rolled-back state machine is still readable"

    # The control stack's machine is untouched by the other stack's rollback.
    assert sfn.describe_state_machine(stateMachineArn=kept_arn)["status"] == "ACTIVE", (
        "control state machine is no longer ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
