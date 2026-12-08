"""deploy-retrieval-instruction-name-change-replaces-and-deletes-the-old-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-retrieval-instruction-name-change-replaces-and-deletes-the-old-one"
GROUP = "deploy"
SERVICES = ["bedrock-agent", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None, mask=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run value in ``mask`` read as <id>.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in mask:
            text = text.replace(value, "<id>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_FIELDS = {"RetrievalGuidance": "Look in the installation guide before the parts catalogue."}


def _template(name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Steer": {"Type": "AWS::Bedrock::RetrievalInstruction", "Properties": {
            "Name": name,
            "Description": "replacement subject",
            "Instruction": _FIELDS,
        }}},
        "Outputs": {"SteerId": {"Value": {"Fn::GetAtt": ["Steer", "RetrievalInstructionId"]}}},
    })


def _ids_named(ba, name):
    """Ids of every listed retrieval instruction called ``name``, all pages read."""
    return sorted(s["retrievalInstructionId"] for s in paginate(
        ba, "list_retrieval_instructions", "retrievalInstructionSummaries") if s["name"] == name)


_MISSING = ("ResourceNotFoundException", "Retrieval instruction <id> was not found in this account.")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a CloudFormation RetrievalInstruction's create-only Name makes a new instruction
    under the new name and deletes the old one, which bedrock-agent then reports not found.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrock-retrievalinstruction.html
    """
    ba = ctx.client("bedrock-agent")
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-cfnri-rp-")
    old_name = ctx.unique_name("sim2real-cfnri-rp-a-")
    new_name = ctx.unique_name("sim2real-cfnri-rp-b-")

    stack_id = create_stack(ctx, cf, stack, _template(old_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    old_id = stack_outputs(cf, stack_id)["SteerId"]
    listed = until(lambda: _ids_named(ba, old_name), bool)
    assert listed == [old_id], f"{len(listed)} listed under the first name, GetAtt id not among them"
    before = ba.get_retrieval_instruction(retrievalInstructionId=old_id)
    assert before["name"] == old_name, f"first instruction is named {before['name']!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(new_name))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    new_id = stack_outputs(cf, stack_id)["SteerId"]
    assert new_id != old_id, "a Name change kept the same retrieval instruction id"

    after = until(lambda: ba.get_retrieval_instruction(retrievalInstructionId=new_id),
                  lambda r: r["lastTransitionStatus"] != "CREATING", timeout_s=240.0)
    got = {k: after.get(k) for k in ("name", "description", "instruction", "status",
                                     "lastTransitionStatus")}
    want = {"name": new_name, "description": "replacement subject",
            "instruction": {"retrievalGuidance": _FIELDS["RetrievalGuidance"]},
            "status": "ACTIVE", "lastTransitionStatus": "CREATE_SUCCESSFUL"}
    assert got == want, f"replacement reads {got!r}, expected {want!r}"

    # The old physical resource is removed in the update's cleanup phase, while the stack lives.
    until_raises(lambda: ba.get_retrieval_instruction(retrievalInstructionId=old_id))
    expect_error(lambda: ba.get_retrieval_instruction(retrievalInstructionId=old_id),
                 *_MISSING, mask=(old_id,))
    names = (until(lambda: _ids_named(ba, old_name), lambda r: r == []),
             until(lambda: _ids_named(ba, new_name), bool))
    assert names == ([], [new_id]), f"listed by old and new name: {[len(n) for n in names]!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: ba.get_retrieval_instruction(retrievalInstructionId=new_id))
    expect_error(lambda: ba.get_retrieval_instruction(retrievalInstructionId=new_id),
                 *_MISSING, mask=(new_id,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
