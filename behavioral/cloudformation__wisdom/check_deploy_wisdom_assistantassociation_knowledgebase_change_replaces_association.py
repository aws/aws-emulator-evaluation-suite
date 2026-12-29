"""deploy-wisdom-assistantassociation-knowledgebase-change-replaces-association."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wisdom-assistantassociation-knowledgebase-change-replaces-association"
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

_LINK_GONE = ("ResourceNotFoundException", "Assistant Association does not exist.")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _ids(cf, stack_id):
    """The stack's assistant, knowledge base and association ids, each a lowercase UUID."""
    out = stack_outputs(cf, stack_id)
    ids = tuple(out[k] for k in ("AgentId", "ShelfAId", "ShelfBId", "LinkId"))
    shapes = [bool(_UUID.fullmatch(v)) for v in ids]
    assert shapes == [True] * 4, f"(assistant, kb a, kb b, association) UUID-shaped {shapes!r}"
    return ids


def _template(prefix: str, target: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Agent": {"Type": "AWS::Wisdom::Assistant",
                      "Properties": {"Name": f"{prefix}-agent", "Type": "AGENT"}},
            "ShelfA": {"Type": "AWS::Wisdom::KnowledgeBase",
                       "Properties": {"Name": f"{prefix}-shelfa", "KnowledgeBaseType": "CUSTOM"}},
            "ShelfB": {"Type": "AWS::Wisdom::KnowledgeBase",
                       "Properties": {"Name": f"{prefix}-shelfb", "KnowledgeBaseType": "CUSTOM"}},
            "Link": {"Type": "AWS::Wisdom::AssistantAssociation", "Properties": {
                "AssistantId": {"Fn::GetAtt": ["Agent", "AssistantId"]},
                "AssociationType": "KNOWLEDGE_BASE",
                "Association": {"KnowledgeBaseId": {"Fn::GetAtt": [target, "KnowledgeBaseId"]}},
            }},
        },
        "Outputs": {
            "AgentId": {"Value": {"Fn::GetAtt": ["Agent", "AssistantId"]}},
            "ShelfAId": {"Value": {"Fn::GetAtt": ["ShelfA", "KnowledgeBaseId"]}},
            "ShelfBId": {"Value": {"Fn::GetAtt": ["ShelfB", "KnowledgeBaseId"]}},
            "LinkId": {"Value": {"Fn::GetAtt": ["Link", "AssistantAssociationId"]}},
        },
    })


def _change_rows(cf, stack_id, template):
    """Plan an UPDATE change set; return its id and (logical id, action, replacement, targets)."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-relink",
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    cs = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
               lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}: {cs.get('StatusReason')!r}"
    out = []
    for item in paginate(cf, "describe_change_set", "Changes", ChangeSetName=cs_id):
        rc = item["ResourceChange"]
        out.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), sorted(
            (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
            for d in rc.get("Details", []) if d["Target"].get("Attribute") == "Properties")))
    return cs_id, out


def _links(wis, agent_id):
    return sorted((a["assistantAssociationId"],
                   a["associationData"]["knowledgeBaseAssociation"]["knowledgeBaseId"])
                  for a in paginate(wis, "list_assistant_associations",
                                    "assistantAssociationSummaries", assistantId=agent_id))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Pointing a CloudFormation AssistantAssociation at another knowledge base replaces it: a new
    association id links the second knowledge base, the old id is gone and the assistant stays.
    """
    wis = ctx.client("wisdom")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-wislink-")

    stack_id = create_stack(ctx, cfn, stack, _template(stack, "ShelfA"))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    agent, shelf_a, shelf_b, old_link = _ids(cfn, stack_id)
    links = until(lambda: _links(wis, agent), bool)
    assert links == [(old_link, shelf_a)], f"associations before the change {links!r}"

    cs_id, rows = _change_rows(cfn, stack_id, _template(stack, "ShelfB"))
    assert [r[:3] for r in rows] == [("Link", "Modify", "True")], f"planned changes {rows!r}"
    assert ("Association", "Always") in rows[0][3], f"targets of the Link change {rows[0][3]!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id), 'Link')!r}")

    *kept_ids, new_link = _ids(cfn, stack_id)
    got = tuple(kept_ids)
    assert got == (agent, shelf_a, shelf_b), f"(assistant, knowledge bases) after update {got!r}"
    assert new_link != old_link, f"the association kept its id {new_link!r}"
    link = wis.get_assistant_association(
        assistantId=agent, assistantAssociationId=new_link)["assistantAssociation"]
    got = (link["associationType"],
           link["associationData"]["knowledgeBaseAssociation"]["knowledgeBaseId"])
    assert got == ("KNOWLEDGE_BASE", shelf_b), f"replacement association (type, kb) {got!r}"
    until_raises(lambda: wis.get_assistant_association(
        assistantId=agent, assistantAssociationId=old_link))
    expect_error(lambda: wis.get_assistant_association(
        assistantId=agent, assistantAssociationId=old_link), *_LINK_GONE)
    links = until(lambda: _links(wis, agent), lambda r: r == [(new_link, shelf_b)])
    assert links == [(new_link, shelf_b)], f"associations after the change {links!r}"
    kept = wis.get_assistant(assistantId=agent)["assistant"]
    got = (kept["name"], kept["type"], kept["status"])
    assert got == (f"{stack}-agent", "AGENT", "ACTIVE"), f"assistant after the update {got!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: wis.get_assistant(assistantId=agent))
    expect_error(lambda: wis.get_assistant(assistantId=agent),
                 "ResourceNotFoundException", "Assistant does not exist.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
