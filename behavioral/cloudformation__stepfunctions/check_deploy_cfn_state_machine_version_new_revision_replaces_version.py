"""deploy-cfn-state-machine-version-new-revision-replaces-version."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-state-machine-version-new-revision-replaces-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

#: Caps on polls of asynchronous work; each only stops a poll that would otherwise hang.
_STACK_CAP_S = 600.0
_EXECUTION_CAP_S = 120.0


def _template(machine_name: str, colour: str) -> str:
    """A Pass-only machine answering *colour* and a version pinned to its current revision."""
    definition = {
        "StartAt": "Paint",
        "States": {"Paint": {"Type": "Pass", "Result": {"colour": colour}, "End": True}},
    }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Assumable": {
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
                "Painter": {
                    "Type": "AWS::StepFunctions::StateMachine",
                    "Properties": {
                        "StateMachineName": machine_name,
                        "RoleArn": {"Fn::GetAtt": ["Assumable", "Arn"]},
                        "Definition": definition,
                    },
                },
                "Snapshot": {
                    "Type": "AWS::StepFunctions::StateMachineVersion",
                    "Properties": {
                        "StateMachineArn": {"Ref": "Painter"},
                        "StateMachineRevisionId": {
                            "Fn::GetAtt": ["Painter", "StateMachineRevisionId"]
                        },
                    },
                },
            },
            "Outputs": {
                "PainterArn": {"Value": {"Ref": "Painter"}},
                "Revision": {"Value": {"Fn::GetAtt": ["Painter", "StateMachineRevisionId"]}},
                "SnapshotArn": {"Value": {"Ref": "Snapshot"}},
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


def _colour_of(ctx, sfn, target_arn: str) -> tuple[str, object]:
    """Run *target_arn* once to a terminal status; return (status, parsed output)."""
    started = sfn.start_execution(
        stateMachineArn=target_arn, name=ctx.unique_name("paint-"), input="{}"
    )
    deadline = time.monotonic() + _EXECUTION_CAP_S
    while True:
        ex = sfn.describe_execution(executionArn=started["executionArn"])
        if ex["status"] != "RUNNING":
            return ex["status"], json.loads(ex.get("output", "null"))
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {_EXECUTION_CAP_S}s")
        time.sleep(2)


def _painted(sfn, version_arn: str) -> str:
    """The colour the Pass state of *version_arn*'s stored definition returns."""
    definition = json.loads(sfn.describe_state_machine(stateMachineArn=version_arn)["definition"])
    return definition["States"]["Paint"]["Result"]["colour"]


def _version_arns(sfn, machine_arn: str) -> list[str]:
    """Every published version ARN of *machine_arn*, following nextToken."""
    arns: list[str] = []
    kwargs = {"stateMachineArn": machine_arn}
    while True:
        page = sfn.list_state_machine_versions(**kwargs)
        arns.extend(v["stateMachineVersionArn"] for v in page["stateMachineVersions"])
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) *fn* is refused with; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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
    """A version's StateMachineRevisionId is create-only: a new revision replaces the version.

    The stack publishes version 2 pinned to the new definition and deletes version 1.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack_name = ctx.unique_name("sim2real-xsvc-smver-")
    machine_name = ctx.unique_name("sim2real-xsvc-smver-sm-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(machine_name, "red"),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    created = _settled_stack(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    before = _outputs(created)
    machine_arn = before["PainterArn"]
    first_version = f"{machine_arn}:1"
    assert before["SnapshotArn"] == first_version, (
        f"the first published version must be number 1: {before['SnapshotArn']!r}"
    )
    # A machine never updated carries no revisionId; CloudFormation reports it as INITIAL.
    current = sfn.describe_state_machine(stateMachineArn=machine_arn)
    assert (before["Revision"], "revisionId" in current) == ("INITIAL", False), (
        f"an unrevised machine: GetAtt {before['Revision']!r}, "
        f"describe revisionId {current.get('revisionId')!r}"
    )
    pinned = _painted(sfn, first_version)
    assert pinned == "red", f"version 1 must freeze the first definition, it paints {pinned!r}"

    cfn.update_stack(
        StackName=stack_id,
        TemplateBody=_template(machine_name, "blue"),
        Capabilities=["CAPABILITY_IAM"],
    )
    updated = _settled_stack(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"stack update ended {updated['StackStatus']!r}: {updated.get('StackStatusReason')!r}"
    )
    after = _outputs(updated)
    second_version = f"{machine_arn}:2"
    assert (after["PainterArn"], after["SnapshotArn"]) == (machine_arn, second_version), (
        f"the machine updates in place and the version is replaced by number 2: {after!r}"
    )
    assert after["Revision"] != before["Revision"], (
        f"a definition change must mint a new revision id, both are {after['Revision']!r}"
    )
    current = sfn.describe_state_machine(stateMachineArn=machine_arn)
    assert current.get("revisionId") == after["Revision"], (
        f"GetAtt StateMachineRevisionId must follow the update: "
        f"{current.get('revisionId')!r} vs {after['Revision']!r}"
    )
    republished = _painted(sfn, second_version)
    assert republished == "blue", f"version 2 must hold the new definition, it paints {republished!r}"

    ran = _colour_of(ctx, sfn, second_version)
    assert ran == ("SUCCEEDED", {"colour": "blue"}), (
        f"version 2 must run the updated definition, its execution gave {ran!r}"
    )
    published = _version_arns(sfn, machine_arn)
    assert published == [second_version], f"only version 2 may remain published: {published!r}"
    gone = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=first_version))
    assert gone == (
        "StateMachineDoesNotExist",
        f"State Machine Version Does Not Exist: '{first_version}'",
    ), (
        f"the replaced version 1 must be deleted, DescribeStateMachine answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
