"""deploy-wisdom-assistantassociation-type-change-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wisdom-assistantassociation-type-change-rejected-and-rolled-back"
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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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

_GONE = ("ResourceNotFoundException", "Assistant Association does not exist.")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")
_CODE = re.compile(r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$")


def _handler_code(reason):
    """The HandlerErrorCode a registry handler appended to its failure reason."""
    m = _CODE.search(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return m["code"]


def events_after(events):
    """The stack events from the start of the last stack update, oldest first."""
    starts = [i for i, e in enumerate(events)
              if e["LogicalResourceId"] == e["StackName"]
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, f"no stack update started: {decisive_rows(events)!r}"
    return events[starts[-1]:]


def _template(prefix: str, association_type: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Bot": {"Type": "AWS::Wisdom::Assistant",
                    "Properties": {"Name": f"{prefix}-bot", "Type": "AGENT"}},
            "Library": {"Type": "AWS::Wisdom::KnowledgeBase",
                        "Properties": {"Name": f"{prefix}-lib", "KnowledgeBaseType": "CUSTOM"}},
            "Binding": {"Type": "AWS::Wisdom::AssistantAssociation", "Properties": {
                "AssistantId": {"Fn::GetAtt": ["Bot", "AssistantId"]},
                "AssociationType": association_type,
                "Association": {"KnowledgeBaseId": {"Fn::GetAtt": ["Library", "KnowledgeBaseId"]}},
            }},
        },
        "Outputs": {
            "BotId": {"Value": {"Fn::GetAtt": ["Bot", "AssistantId"]}},
            "LibraryId": {"Value": {"Fn::GetAtt": ["Library", "KnowledgeBaseId"]}},
            "BindingId": {"Value": {"Fn::GetAtt": ["Binding", "AssistantAssociationId"]}},
        },
    })


def _planned(cf, stack_id, template):
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-retype",
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    state = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                  lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert state["Status"] == "CREATE_COMPLETE", (
        f"change set {state['Status']!r}: {state.get('StatusReason')!r}")
    rows = []
    for c in paginate(cf, "describe_change_set", "Changes", ChangeSetName=cs_id):
        rc = c["ResourceChange"]
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), sorted(
            (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
            for d in rc.get("Details", []) if d["Target"].get("Attribute") == "Properties")))
    return cs_id, rows


def _bindings(wis, bot_id):
    return sorted((a["assistantAssociationId"], a["associationType"],
                   a["associationData"]["knowledgeBaseAssociation"]["knowledgeBaseId"])
                  for a in paginate(wis, "list_assistant_associations",
                                    "assistantAssociationSummaries", assistantId=bot_id))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Retyping a CloudFormation AssistantAssociation to EXTERNAL_BEDROCK_KNOWLEDGE_BASE with a
    knowledge base id plans a replacement Wisdom refuses (InvalidRequest); the original is deleted
    first, so the rollback rebuilds the association under a new id.
    """
    wis = ctx.client("wisdom")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-wistype-")

    stack_id = create_stack(ctx, cfn, stack, _template(stack, "KNOWLEDGE_BASE"))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    out = stack_outputs(cfn, stack_id)
    bot, library, binding = out["BotId"], out["LibraryId"], out["BindingId"]
    shapes = [bool(_UUID.fullmatch(v)) for v in (bot, library, binding)]
    assert shapes == [True] * 3, f"(assistant, kb, association) ids UUID-shaped {shapes!r}"
    seen = until(lambda: _bindings(wis, bot), bool)
    assert seen == [(binding, "KNOWLEDGE_BASE", library)], f"associations at create {seen!r}"

    cs_id, rows = _planned(cfn, stack_id, _template(stack, "EXTERNAL_BEDROCK_KNOWLEDGE_BASE"))
    assert rows == [("Binding", "Modify", "True", [("AssociationType", "Always")])], (
        f"planned changes for the retype {rows!r}")
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cfn, stack_id)
    events = stack_events(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"retype ended {status!r}: {decisive_rows(events, 'Binding')!r}")
    rows = decisive_rows(events_after(events), "Binding")
    want = [("Binding", "DELETE_COMPLETE"), ("Binding", "CREATE_FAILED"),
            ("Binding", "UPDATE_FAILED"), ("Binding", "CREATE_COMPLETE")]
    assert is_subsequence(want, rows), f"Binding rows of the retype {rows!r}"
    codes = sorted({_handler_code(e.get("ResourceStatusReason")) for e in events
                    if (e["LogicalResourceId"], e["ResourceStatus"]) == ("Binding", "CREATE_FAILED")})
    assert codes == ["InvalidRequest"], f"handler error codes of the refused create {codes!r}"

    # The original association was deleted before the refused create; the rollback rebuilt it
    # with the template's knowledge base under a new id.
    seen = until(lambda: _bindings(wis, bot), lambda r: len(r) == 1 and r[0][0] != binding)
    rebuilt = seen[0][0]
    assert _UUID.fullmatch(rebuilt), f"rebuilt association id is no UUID ({len(rebuilt)} chars)"
    assert seen == [(rebuilt, "KNOWLEDGE_BASE", library)], f"associations after rollback {seen!r}"
    until_raises(lambda: wis.get_assistant_association(
        assistantId=bot, assistantAssociationId=binding))
    expect_error(lambda: wis.get_assistant_association(
        assistantId=bot, assistantAssociationId=binding), *_GONE)
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Binding")["StackResourceDetail"]
    got = (physical["PhysicalResourceId"], physical["ResourceStatus"])
    assert got == (f"{rebuilt}|{bot}", "UPDATE_COMPLETE"), f"Binding resource after rollback {got!r}"
    link = wis.get_assistant_association(
        assistantId=bot, assistantAssociationId=rebuilt)["assistantAssociation"]
    got = (link["associationType"],
           link["associationData"]["knowledgeBaseAssociation"]["knowledgeBaseId"])
    assert got == ("KNOWLEDGE_BASE", library), f"rebuilt association (type, kb) {got!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: wis.get_assistant(assistantId=bot))
    expect_error(lambda: wis.get_assistant(assistantId=bot),
                 "ResourceNotFoundException", "Assistant does not exist.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
