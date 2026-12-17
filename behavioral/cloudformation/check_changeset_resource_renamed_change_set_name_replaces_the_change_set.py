"""changeset-resource-renamed-change-set-name-replaces-the-change-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "changeset-resource-renamed-change-set-name-replaces-the-change-set"
GROUP = "iac-replacement"
SERVICES = ["cloudformation"]

_STACK_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_CS_DONE = {"CREATE_COMPLETE", "FAILED"}
_BASE = {"Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}}
_PROPOSED = {"Resources": {
    "Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
    "Extra": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
}}


def _until(ctx, read, done, what):
    """Poll ``read()`` every 2 s until its value is in ``done``; return it, or raise at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else min(300.0, left - 90))
    while True:
        value = read()
        if value in done:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} at the deadline")
        time.sleep(2)


def _stack_status(cfn, stack_id):
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove_stack(ctx, cfn, stack_id):
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _until(ctx, lambda: _stack_status(cfn, stack_id), _STACK_DONE, "stack before delete")
    cfn.delete_stack(StackName=stack_id)
    end = _until(ctx, lambda: _stack_status(cfn, stack_id), {"DELETE_COMPLETE", "DELETE_FAILED"},
                 "stack delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _launch(ctx, cfn, name, body):
    """CreateStack tagged with its own name; the delete is registered as soon as AWS answers."""
    stack_id = cfn.create_stack(StackName=name, TemplateBody=json.dumps(body),
                                Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    end = _until(ctx, lambda: _stack_status(cfn, stack_id), _STACK_DONE, f"stack {name}")
    assert end == "CREATE_COMPLETE", f"stack {name} ended {end!r}"
    return stack_id


def _holder(target_name, cs_name):
    return {
        "Resources": {"Proposal": {"Type": "AWS::CloudFormation::ChangeSet", "Properties": {
            "StackName": target_name, "ChangeSetName": cs_name,
            "TemplateBody": json.dumps(_PROPOSED)}}},
        "Outputs": {"ProposalId": {"Value": {"Ref": "Proposal"}}},
    }


def _ref(cfn, stack_id):
    outputs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in outputs}["ProposalId"]


def _change_sets_on(cfn, stack_id):
    pages = cfn.get_paginator("list_change_sets").paginate(StackName=stack_id)
    return sorted((s["ChangeSetName"], s["ChangeSetId"]) for p in pages for s in p["Summaries"])


def _missing(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {result!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """ChangeSetName on AWS::CloudFormation::ChangeSet is create-only: renaming it is planned as a
    replacement, and the update makes a new change set on the target and removes the old one.
    """
    cfn = ctx.client("cloudformation")
    target_name = ctx.unique_name("sim2real-behav-csrn-target-")
    old_name = ctx.unique_name("sim2real-behav-csrn-a-")
    new_name = ctx.unique_name("sim2real-behav-csrn-b-")

    target_id = _launch(ctx, cfn, target_name, _BASE)
    holder_id = _launch(ctx, cfn, ctx.unique_name("sim2real-behav-csrn-holder-"),
                        _holder(target_name, old_name))
    old_id = _ref(cfn, holder_id)
    assert _change_sets_on(cfn, target_id) == [(old_name, old_id)], (
        f"target change sets before the rename: {_change_sets_on(cfn, target_id)!r}"
    )

    plan_name = ctx.unique_name("sim2real-behav-csrn-plan-")
    cfn.create_change_set(StackName=holder_id, ChangeSetName=plan_name,
                          TemplateBody=json.dumps(_holder(target_name, new_name)))
    ctx.on_cleanup(lambda: _delete_plan(cfn, holder_id, plan_name))
    status = _until(ctx, lambda: cfn.describe_change_set(
        StackName=holder_id, ChangeSetName=plan_name)["Status"], _CS_DONE, "holder change set")
    assert status == "CREATE_COMPLETE", f"the holder's change set ended {status!r}"
    plan = cfn.describe_change_set(StackName=holder_id, ChangeSetName=plan_name)
    planned = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
                c["ResourceChange"]["Replacement"]) for c in plan["Changes"]]
    assert planned == [("Modify", "Proposal", "True")], f"planned changes {planned!r}"
    causes = sorted((d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
                    for d in plan["Changes"][0]["ResourceChange"]["Details"])
    assert ("Properties", "ChangeSetName", "Always") in causes, f"change details {causes!r}"

    cfn.execute_change_set(StackName=holder_id, ChangeSetName=plan_name)
    end = _until(ctx, lambda: _stack_status(cfn, holder_id), _STACK_DONE, "holder update")
    assert end == "UPDATE_COMPLETE", f"the holder update ended {end!r}"

    new_id = _ref(cfn, holder_id)
    assert new_id != old_id, "Ref still names the original change set after a replacement"
    assert _change_sets_on(cfn, target_id) == [(new_name, new_id)], (
        f"target change sets after the rename: {_change_sets_on(cfn, target_id)!r}"
    )
    code, message = _missing(lambda: cfn.describe_change_set(ChangeSetName=old_id))
    assert code == "ChangeSetNotFound", f"the replaced change set answers {code!r}"
    assert message.startswith("ChangeSet [") and message.endswith("] does not exist"), message
    assert old_id in message, f"the refusal names another change set: {message!r}"
    physical = cfn.describe_stack_resource(StackName=holder_id, LogicalResourceId="Proposal")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == new_id, (
        "the holder's resource does not name the new change set"
    )

    _remove_stack(ctx, cfn, holder_id)
    code, message = _missing(lambda: cfn.describe_change_set(ChangeSetName=new_id))
    assert code == "ChangeSetNotFound", f"after the stack's deletion the change set answers {code!r}"
    assert message.startswith("ChangeSet [") and message.endswith("] does not exist"), message
    assert new_id in message, f"the refusal names another change set: {message!r}"
    assert _stack_status(cfn, target_id) == "CREATE_COMPLETE", "the target stack changed status"


def _delete_plan(cfn, holder_id, plan_name):
    """Delete the holder's own change set if it was never executed."""
    try:
        cfn.delete_change_set(StackName=holder_id, ChangeSetName=plan_name)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ChangeSetNotFound":
            return
        if code == "ValidationError" and "does not exist" in exc.response["Error"]["Message"]:
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
