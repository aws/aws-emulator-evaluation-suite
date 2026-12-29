"""deploy-wisdom-assistant-name-change-replaces-assistant."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wisdom-assistant-name-change-replaces-assistant"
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

_ASSISTANT_GONE = ("ResourceNotFoundException", "Assistant does not exist.")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _assistant_ref(ctx, client, outputs):
    """The (id, ARN) a stack output pair names, the id a lowercase UUID and the ARN built from it."""
    assistant_id, arn = outputs["HelperId"], outputs["HelperArn"]
    assert _UUID.fullmatch(assistant_id), f"AssistantId is not a UUID: {len(assistant_id)} chars"
    want = f"arn:{client.meta.partition}:wisdom:{ctx.region}:{ctx.account}:assistant/{assistant_id}"
    assert arn == want, "AssistantArn is not arn:<partition>:wisdom:<region>:<account>:assistant/<id>"
    return assistant_id, arn


def _assistant_template(assistant_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Helper": {
                "Type": "AWS::Wisdom::Assistant",
                "Properties": {"Name": assistant_name, "Type": "AGENT",
                               "Description": "sim2real assistant replaced on rename"},
            },
        },
        "Outputs": {
            "HelperId": {"Value": {"Fn::GetAtt": ["Helper", "AssistantId"]}},
            "HelperArn": {"Value": {"Fn::GetAtt": ["Helper", "AssistantArn"]}},
        },
    })


def _planned_changes(cf, stack_id, change_set_name, template):
    """Create an UPDATE change set, wait until it is planned, and return its resource rows."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=change_set_name,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    planned = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                    lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert planned["Status"] == "CREATE_COMPLETE", (
        f"change set ended {planned['Status']!r}: {planned.get('StatusReason')!r}")
    rows = []
    for change in paginate(cf, "describe_change_set", "Changes", ChangeSetName=cs_id):
        rc = change["ResourceChange"]
        targets = sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                         for d in rc.get("Details", [])
                         if d["Target"].get("Attribute") == "Properties")
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), targets))
    return cs_id, rows


def _named(wis, *names):
    return sorted((a["name"], a["assistantId"])
                  for a in paginate(wis, "list_assistants", "assistantSummaries")
                  if a["name"] in names)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation Wisdom assistant replaces it: the change set plans a replacement,
    and after the update a new assistant id carries the new name while the old id is gone.
    """
    wis = ctx.client("wisdom")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-wisren-")
    first, second = f"{stack}-one", f"{stack}-two"

    stack_id = create_stack(ctx, cfn, stack, _assistant_template(first))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    old_id, old_arn = _assistant_ref(ctx, wis, stack_outputs(cfn, stack_id))
    listed = until(lambda: _named(wis, first, second), bool)
    assert listed == [(first, old_id)], f"assistants listed before the rename: {listed!r}"

    cs_id, rows = _planned_changes(cfn, stack_id, "sim2real-rename", _assistant_template(second))
    assert rows == [("Helper", "Modify", "True", [("Name", "Always")])], (
        f"planned changes for the rename {rows!r}")
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cfn, stack_id), 'Helper')!r}")

    new_id, new_arn = _assistant_ref(ctx, wis, stack_outputs(cfn, stack_id))
    assert new_id != old_id, f"the renamed assistant kept its id {new_id!r}"
    assert new_arn != old_arn, f"the ARN stayed {new_arn!r}"
    got = wis.get_assistant(assistantId=new_id)["assistant"]
    assert (got["assistantId"], got["name"], got["assistantArn"]) == (
        new_id, second, new_arn), f"GetAssistant of the replacement {got!r}"
    until_raises(lambda: wis.get_assistant(assistantId=old_id))
    expect_error(lambda: wis.get_assistant(assistantId=old_id), *_ASSISTANT_GONE)
    listed = until(lambda: _named(wis, first, second), lambda r: r == [(second, new_id)])
    assert listed == [(second, new_id)], f"assistants listed after the rename: {listed!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: wis.get_assistant(assistantId=new_id))
    expect_error(lambda: wis.get_assistant(assistantId=new_id), *_ASSISTANT_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
