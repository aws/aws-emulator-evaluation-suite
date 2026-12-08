"""deploy-cfn-cleanrooms-privacy-budget-template-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-cleanrooms-privacy-budget-template-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cleanrooms", "cloudformation"]

# CloudFormation helpers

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
    """CreateStack tagged sim2real=<name>; its delete is registered before the call."""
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

_MISSING = "ResourceNotFoundException"


def _open_collaboration(ctx, cr, label):
    """A one-member collaboration plus the caller's membership, torn down collaboration-first."""
    name = ctx.unique_name(f"sim2real-crcfn-{label}-")
    collab = cr.create_collaboration(
        name=name, description="target of a CloudFormation deploy", members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags={"sim2real": name},
    )["collaboration"]
    member_ids = []
    ctx.on_cleanup(lambda cid=collab["id"]: _close_collaboration(cr, cid, member_ids))
    membership = cr.create_membership(
        collaborationIdentifier=collab["id"], queryLogStatus="DISABLED", tags={"sim2real": name},
    )["membership"]
    member_ids.append(membership["id"])
    return collab, membership


def _close_collaboration(cr, collab_id, member_ids):
    """The creator's active membership is refused a delete, so the collaboration goes first."""
    try:
        cr.delete_collaboration(collaborationIdentifier=collab_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise
    for member_id in member_ids:
        deadline = time.monotonic() + 90
        status = None
        while status != "COLLABORATION_DELETED":
            status = cr.get_membership(membershipIdentifier=member_id)["membership"]["status"]
            if status != "COLLABORATION_DELETED":
                if time.monotonic() > deadline:
                    raise AssertionError(f"membership {member_id} still {status!r}")
                time.sleep(2)
        try:
            cr.delete_membership(membershipIdentifier=member_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise


def _template(membership_id, epsilon, noise, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Budget": {"Type": "AWS::CleanRooms::PrivacyBudgetTemplate", "Properties": {
            "MembershipIdentifier": membership_id,
            "AutoRefresh": "NONE",
            "PrivacyBudgetType": "DIFFERENTIAL_PRIVACY",
            "Parameters": {"Epsilon": epsilon, "UsersNoisePerQuery": noise},
            "Tags": [{"Key": "sim2real-budget", "Value": label}],
        }}},
        "Outputs": {
            "BudgetRef": {"Value": {"Ref": "Budget"}},
            "BudgetArn": {"Value": {"Fn::GetAtt": ["Budget", "Arn"]}},
            "BudgetId": {"Value": {"Fn::GetAtt": ["Budget", "PrivacyBudgetTemplateIdentifier"]}},
            "CollabId": {"Value": {"Fn::GetAtt": ["Budget", "CollaborationIdentifier"]}},
            "CollabArn": {"Value": {"Fn::GetAtt": ["Budget", "CollaborationArn"]}},
            "MemberArn": {"Value": {"Fn::GetAtt": ["Budget", "MembershipArn"]}},
        },
    })


def _budget_view(tpl):
    return {k: tpl.get(k) for k in ("membershipId", "membershipArn", "collaborationId",
                                    "collaborationArn", "autoRefresh", "privacyBudgetType",
                                    "parameters")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation differential-privacy budget template reads back through Clean Rooms.

    Ref, GetAtt values, parameters and tags match the membership and collaboration views; an
    in-place epsilon update keeps the same template, and the stack delete removes it.
    """
    cf = ctx.client("cloudformation")
    cr = ctx.client("cleanrooms")
    collab, membership = _open_collaboration(ctx, cr, "pbt")
    member_id = membership["id"]
    stack = ctx.unique_name("sim2real-crcfn-pbt-stack-")
    label = ctx.unique_name("budget-")

    stack_id = create_stack(ctx, cf, stack, _template(member_id, 3, 20, label))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)

    # Ref against the membership's own paginated list, never only a read keyed by the Ref.
    listed = until(lambda: paginate(cr, "list_privacy_budget_templates",
                                    "privacyBudgetTemplateSummaries",
                                    membershipIdentifier=member_id), bool)
    # Ref joins the primary identifier: "<template id>|<membership id>".
    assert [f"{t['id']}|{t['membershipId']}" for t in listed] == [out["BudgetRef"]], (
        f"ListPrivacyBudgetTemplates {listed!r} for Ref {out['BudgetRef']!r}"
    )
    assert [t["arn"] for t in listed] == [out["BudgetArn"]], f"GetAtt Arn {out['BudgetArn']!r}"
    budget_id = out["BudgetId"]
    tpl = cr.get_privacy_budget_template(
        membershipIdentifier=member_id, privacyBudgetTemplateIdentifier=budget_id
    )["privacyBudgetTemplate"]
    assert (tpl["id"], tpl["arn"]) == (budget_id, out["BudgetArn"]), (
        f"GetPrivacyBudgetTemplate id/arn {(tpl['id'], tpl['arn'])!r}, GetAtt "
        f"{(budget_id, out['BudgetArn'])!r}"
    )
    want = {
        "membershipId": member_id, "membershipArn": membership["arn"],
        "collaborationId": collab["id"], "collaborationArn": collab["arn"],
        "autoRefresh": "NONE", "privacyBudgetType": "DIFFERENTIAL_PRIVACY",
        "parameters": {"differentialPrivacy": {"epsilon": 3, "usersNoisePerQuery": 20}},
    }
    assert _budget_view(tpl) == want, f"GetPrivacyBudgetTemplate {_budget_view(tpl)!r}"
    got_atts = (out["CollabId"], out["CollabArn"], out["MemberArn"])
    assert got_atts == (collab["id"], collab["arn"], membership["arn"]), (
        f"GetAtt collaboration/membership {got_atts!r}"
    )
    budget_tags = cr.list_tags_for_resource(resourceArn=tpl["arn"])["tags"]
    want_tags = {"sim2real": stack, "sim2real-budget": label,
                 "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "Budget"}
    assert budget_tags == want_tags, f"tags {budget_tags!r}"

    # The collaboration-scoped view of the same template.
    shared = cr.get_collaboration_privacy_budget_template(
        collaborationIdentifier=collab["id"], privacyBudgetTemplateIdentifier=budget_id
    )["collaborationPrivacyBudgetTemplate"]
    shared_view = (shared["arn"], shared["creatorAccountId"], shared["parameters"])
    assert shared_view == (tpl["arn"], ctx.account, want["parameters"]), (
        f"GetCollaborationPrivacyBudgetTemplate arn/creator/parameters {shared_view!r}"
    )

    # Parameters update without interruption: same template, new epsilon and noise.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(member_id, 7, 40, label))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"parameter update ended {status!r}"
    assert stack_outputs(cf, stack_id)["BudgetId"] == budget_id, "the update replaced the template"
    moved = {"differentialPrivacy": {"epsilon": 7, "usersNoisePerQuery": 40}}
    after = until(lambda: cr.get_privacy_budget_template(
        membershipIdentifier=member_id, privacyBudgetTemplateIdentifier=budget_id
    )["privacyBudgetTemplate"], lambda t: t["parameters"] == moved)
    want_after = {**want, "parameters": moved}
    assert _budget_view(after) == want_after, (
        f"GetPrivacyBudgetTemplate after the update {_budget_view(after)!r}"
    )
    assert (after["id"], after["arn"], after["createTime"]) == (
        budget_id, tpl["arn"], tpl["createTime"]
    ), f"id/arn/createTime after the update {(after['id'], after['arn'], after['createTime'])!r}"
    tags_after = cr.list_tags_for_resource(resourceArn=tpl["arn"])["tags"]
    assert tags_after == want_tags, f"tags after the update {tags_after!r}"
    shared_after = until(lambda: cr.get_collaboration_privacy_budget_template(
        collaborationIdentifier=collab["id"], privacyBudgetTemplateIdentifier=budget_id
    )["collaborationPrivacyBudgetTemplate"], lambda t: t["parameters"] == moved)
    shared_after_view = (shared_after["arn"], shared_after["creatorAccountId"],
                         shared_after["parameters"])
    assert shared_after_view == (tpl["arn"], ctx.account, moved), (
        f"GetCollaborationPrivacyBudgetTemplate after the update {shared_after_view!r}"
    )

    delete_stack(cf, stack_id)
    read = lambda: cr.get_privacy_budget_template(  # noqa: E731
        membershipIdentifier=member_id, privacyBudgetTemplateIdentifier=budget_id)
    until_raises(read)
    gone = ("ResourceNotFoundException",
            f"No privacy budget template found with id {budget_id} for membership {member_id}.")
    expect_error(read, *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
