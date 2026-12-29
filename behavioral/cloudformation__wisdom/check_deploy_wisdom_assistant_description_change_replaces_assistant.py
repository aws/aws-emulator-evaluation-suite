"""deploy-wisdom-assistant-description-change-replaces-assistant."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wisdom-assistant-description-change-replaces-assistant"
GROUP = "deploy"
SERVICES = ["cloudformation", "wisdom"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_NOT_FOUND = ("ResourceNotFoundException", "Assistant does not exist.")
_ASSISTANT_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _ref_id(cf, stack_id):
    """The assistant's Ref output, which is its bare AssistantId: a lowercase UUID, not an ARN."""
    ref = stack_outputs(cf, stack_id)["DeskId"]
    assert _ASSISTANT_ID.fullmatch(ref), f"Ref of the assistant is no AssistantId ({len(ref)} chars)"
    return ref


def _template(name: str, description: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Desk": {
                "Type": "AWS::Wisdom::Assistant",
                "Properties": {"Name": name, "Type": "AGENT", "Description": description},
            },
        },
        "Outputs": {"DeskId": {"Value": {"Ref": "Desk"}}},
    })


def _plan(cf, stack_id, template):
    """The (logical id, action, replacement, property targets) rows of a planned UPDATE."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-describe",
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    desc = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {desc['Status']!r}: {desc.get('StatusReason')!r}")
    plan = []
    for row in paginate(cf, "describe_change_set", "Changes", ChangeSetName=cs_id):
        rc = row["ResourceChange"]
        plan.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), sorted(
            (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
            for d in rc.get("Details", []) if d["Target"].get("Attribute") == "Properties")))
    return cs_id, plan


def _mine(wis, name):
    return sorted((a["assistantId"], a.get("description"))
                  for a in paginate(wis, "list_assistants", "assistantSummaries")
                  if a["name"] == name)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing a CloudFormation Wisdom assistant's Description replaces the assistant: the same
    name is served by a new assistant id holding the new description, and the old id is gone.
    """
    wis = ctx.client("wisdom")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-wisdesc-")
    name = f"{stack}-desk"
    old_text, new_text = "first description of the desk", "second description of the desk"

    stack_id = create_stack(ctx, cfn, stack, _template(name, old_text))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    old_id = _ref_id(cfn, stack_id)
    seen = until(lambda: _mine(wis, name), bool)
    assert seen == [(old_id, old_text)], f"ListAssistants before the change {seen!r}"
    first = wis.get_assistant(assistantId=old_id)["assistant"]
    assert first["assistantId"] == old_id, "GetAssistant answers another id than Ref yields"

    cs_id, plan = _plan(cfn, stack_id, _template(name, new_text))
    assert plan == [("Desk", "Modify", "True", [("Description", "Always")])], (
        f"planned changes for the description {plan!r}")
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id), 'Desk')!r}")

    new_id = _ref_id(cfn, stack_id)
    assert new_id != old_id, f"the assistant kept its id {new_id!r} across the change"
    desk = wis.get_assistant(assistantId=new_id)["assistant"]
    assert desk["assistantId"] == new_id, "GetAssistant answers another id than Ref yields"
    arn = f"arn:{wis.meta.partition}:wisdom:{ctx.region}:{ctx.account}:assistant/{new_id}"
    assert desk["assistantArn"] == arn, "assistantArn is not the replacement's assistant ARN"
    got = (desk["name"], desk.get("description"), desk["type"])
    assert got == (name, new_text, "AGENT"), f"GetAssistant of the replacement {got!r}"
    until_raises(lambda: wis.get_assistant(assistantId=old_id))
    expect_error(lambda: wis.get_assistant(assistantId=old_id), *_NOT_FOUND)
    seen = until(lambda: _mine(wis, name), lambda r: r == [(new_id, new_text)])
    assert seen == [(new_id, new_text)], f"ListAssistants after the change {seen!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: wis.get_assistant(assistantId=new_id))
    expect_error(lambda: wis.get_assistant(assistantId=new_id), *_NOT_FOUND)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
