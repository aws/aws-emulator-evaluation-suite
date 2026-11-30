"""deploy-cfn-activity-encryption-change-plans-replacement."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-activity-encryption-change-plans-replacement"
GROUP = "deploy"
SERVICES = ["cloudformation", "stepfunctions"]

#: Caps on polls of asynchronous work; each only stops a poll that would otherwise hang.
_STACK_CAP_S = 600.0
_CHANGE_SET_CAP_S = 180.0

_OWNED_KEY = {"Type": "AWS_OWNED_KEY"}


def _template(activity_name: str, encryption: dict | None) -> str:
    """One activity named *activity_name*, with *encryption* when given."""
    props: dict = {"Name": activity_name}
    if encryption is not None:
        props["EncryptionConfiguration"] = encryption
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Worker": {"Type": "AWS::StepFunctions::Activity", "Properties": props}},
            "Outputs": {
                "WorkerArn": {"Value": {"Ref": "Worker"}},
                "WorkerName": {"Value": {"Fn::GetAtt": ["Worker", "Name"]}},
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


def _planned(ctx, cfn, stack_id: str, body: str) -> tuple[str, dict]:
    """Create a change set for *body*, poll it to computed; return (id, its resource changes)."""
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("act-"), TemplateBody=body
    )["Id"]
    deadline = time.monotonic() + _CHANGE_SET_CAP_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_CHANGE_SET_CAP_S}s")
        time.sleep(3)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = {
        c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
        for c in cs["Changes"]
        if c["Type"] == "Resource"
    }
    return cs_id, changes


def _recreation(change: dict) -> dict:
    """Property name -> RequiresRecreation for one planned resource change."""
    return {
        d["Target"]["Name"]: d["Target"].get("RequiresRecreation")
        for d in change["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) *fn* is refused with; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An activity's EncryptionConfiguration is create-only: changing it plans a replacement.

    Applied together with a new name, the update creates a new activity and deletes the old one.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")
    stack_name = ctx.unique_name("sim2real-xsvc-actenc-")
    first_name = ctx.unique_name("sim2real-xsvc-actenc-a-")
    second_name = ctx.unique_name("sim2real-xsvc-actenc-b-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(first_name, None),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))

    created = _settled_stack(cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended {created['StackStatus']!r}: {created.get('StackStatusReason')!r}"
    )
    first_arn = _outputs(created)["WorkerArn"]
    assert first_arn == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{first_name}", (
        f"Ref of the activity is not its ARN: {first_arn!r}"
    )
    original = sfn.describe_activity(activityArn=first_arn)
    assert original.get("encryptionConfiguration") == {"type": "AWS_OWNED_KEY"}, (
        f"an activity without encryption settings: {original.get('encryptionConfiguration')!r}"
    )

    # Only the encryption settings change: the plan alone shows the replacement.
    probe_id, probe = _planned(ctx, cfn, stack_id, _template(first_name, _OWNED_KEY))
    assert sorted(probe) == ["Worker"], f"planned resources: {sorted(probe)!r}"
    worker = probe["Worker"]
    assert (worker["Action"], worker["Replacement"], worker["PhysicalResourceId"]) == (
        "Modify",
        "True",
        first_arn,
    ), f"the encryption change's planned change: {worker!r}"
    assert _recreation(worker) == {"EncryptionConfiguration": "Always"}, (
        f"EncryptionConfiguration must always force recreation: {_recreation(worker)!r}"
    )
    cfn.delete_change_set(ChangeSetName=probe_id)

    apply_id, applied = _planned(ctx, cfn, stack_id, _template(second_name, _OWNED_KEY))
    both = _recreation(applied["Worker"])
    assert both == {"EncryptionConfiguration": "Always", "Name": "Always"}, (
        f"renaming with the encryption change must recreate on both properties: {both!r}"
    )
    cfn.execute_change_set(ChangeSetName=apply_id)
    updated = _settled_stack(cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"stack update ended {updated['StackStatus']!r}: {updated.get('StackStatusReason')!r}"
    )
    second_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{second_name}"
    outputs = _outputs(updated)
    assert (outputs["WorkerArn"], outputs["WorkerName"]) == (second_arn, second_name), (
        f"the stack must track the replacement activity: {outputs!r}"
    )
    replacement = sfn.describe_activity(activityArn=second_arn)
    assert (replacement["name"], replacement.get("encryptionConfiguration")) == (
        second_name,
        {"type": "AWS_OWNED_KEY"},
    ), (
        f"the replacement activity: name {replacement['name']!r}, "
        f"encryption {replacement.get('encryptionConfiguration')!r}"
    )
    gone = _refusal(lambda: sfn.describe_activity(activityArn=first_arn))
    assert gone == ("ActivityDoesNotExist", f"Activity Does Not Exist: '{first_arn}'"), (
        f"the replaced activity must be deleted, DescribeActivity answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
