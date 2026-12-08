"""deploy-cfn-cleanrooms-analysis-template-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-cleanrooms-analysis-template-round-trip-update-and-delete"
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


def _template(membership_id, description, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Analysis": {"Type": "AWS::CleanRooms::AnalysisTemplate", "Properties": {
            "MembershipIdentifier": membership_id,
            "Name": label,
            "Description": description,
            "Format": "SQL",
            "Source": {"Text": _SQL},
            "AnalysisParameters": [{"Name": "cutoff", "Type": "INTEGER", "DefaultValue": "5"}],
            "Tags": [{"Key": "sim2real-analysis", "Value": label}],
        }}},
        "Outputs": {
            "AnalysisRef": {"Value": {"Ref": "Analysis"}},
            "AnalysisArn": {"Value": {"Fn::GetAtt": ["Analysis", "Arn"]}},
            "AnalysisId": {"Value": {"Fn::GetAtt": ["Analysis", "AnalysisTemplateIdentifier"]}},
            "CollabId": {"Value": {"Fn::GetAtt": ["Analysis", "CollaborationIdentifier"]}},
            "MemberArn": {"Value": {"Fn::GetAtt": ["Analysis", "MembershipArn"]}},
        },
    })


_SQL = "SELECT :cutoff AS cutoff_value"


def _analysis_view(tpl):
    return {k: tpl.get(k) for k in ("name", "membershipId", "membershipArn", "collaborationId",
                                    "collaborationArn", "description", "format", "source",
                                    "analysisParameters")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation SQL analysis template reads back through Clean Rooms, then is deleted.

    Ref, GetAtt values, SQL, parameters and tags match the membership and collaboration views; a
    description update keeps the same template, and the stack delete removes it.
    """
    cf = ctx.client("cloudformation")
    cr = ctx.client("cleanrooms")
    collab, membership = _open_collaboration(ctx, cr, "at")
    member_id = membership["id"]
    stack = ctx.unique_name("sim2real-crcfn-at-stack-")
    label = ctx.unique_name("sim2real_analysis_").replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _template(member_id, "first description", label))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)

    listed = until(lambda: paginate(cr, "list_analysis_templates", "analysisTemplateSummaries",
                                    membershipIdentifier=member_id), bool)
    listed_view = [(t["name"], f"{t['id']}|{t['membershipId']}", t["arn"]) for t in listed]
    assert listed_view == [(label, out["AnalysisRef"], out["AnalysisArn"])], (
        f"ListAnalysisTemplates {listed_view!r} for Ref {out['AnalysisRef']!r}"
    )
    analysis_id = out["AnalysisId"]
    tpl = cr.get_analysis_template(
        membershipIdentifier=member_id, analysisTemplateIdentifier=analysis_id
    )["analysisTemplate"]
    assert (tpl["id"], tpl["arn"]) == (analysis_id, out["AnalysisArn"]), (
        f"GetAnalysisTemplate id/arn {(tpl['id'], tpl['arn'])!r}"
    )
    params = [{"name": "cutoff", "type": "INTEGER", "defaultValue": "5"}]
    want = {
        "name": label, "membershipId": member_id, "membershipArn": membership["arn"],
        "collaborationId": collab["id"], "collaborationArn": collab["arn"],
        "description": "first description", "format": "SQL", "source": {"text": _SQL},
        "analysisParameters": params,
    }
    assert _analysis_view(tpl) == want, f"GetAnalysisTemplate {_analysis_view(tpl)!r}"
    assert tpl["schema"] == {"referencedTables": []}, f"schema {tpl['schema']!r}"
    assert (out["CollabId"], out["MemberArn"]) == (collab["id"], membership["arn"]), (
        f"GetAtt CollaborationIdentifier/MembershipArn {(out['CollabId'], out['MemberArn'])!r}"
    )
    analysis_tags = cr.list_tags_for_resource(resourceArn=tpl["arn"])["tags"]
    want_tags = {"sim2real": stack, "sim2real-analysis": label,
                 "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "Analysis"}
    assert analysis_tags == want_tags, f"tags {analysis_tags!r}"

    # The collaboration-scoped batch view of the same template.
    batch = cr.batch_get_collaboration_analysis_template(
        collaborationIdentifier=collab["id"], analysisTemplateArns=[tpl["arn"]])
    shared = [(t["id"], t["name"], t["creatorAccountId"], t["source"], t["analysisParameters"])
              for t in batch["collaborationAnalysisTemplates"]]
    assert (shared, batch["errors"]) == (
        [(analysis_id, label, ctx.account, {"text": _SQL}, params)], []
    ), f"BatchGetCollaborationAnalysisTemplate {shared!r} errors {batch['errors']!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(member_id, "second description",
                                                               label))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    assert stack_outputs(cf, stack_id)["AnalysisId"] == analysis_id, "the update replaced it"
    after = until(lambda: cr.get_analysis_template(
        membershipIdentifier=member_id, analysisTemplateIdentifier=analysis_id
    )["analysisTemplate"], lambda t: t["description"] == "second description")
    want_after = {**want, "description": "second description"}
    assert _analysis_view(after) == want_after, (
        f"GetAnalysisTemplate after the update {_analysis_view(after)!r}"
    )
    assert (after["id"], after["arn"], after["createTime"]) == (
        analysis_id, tpl["arn"], tpl["createTime"]
    ), f"id/arn/createTime after the update {(after['id'], after['arn'], after['createTime'])!r}"

    delete_stack(cf, stack_id)
    read = lambda: cr.get_analysis_template(  # noqa: E731
        membershipIdentifier=member_id, analysisTemplateIdentifier=analysis_id)
    until_raises(read)
    gone = ("ResourceNotFoundException",
            f"No analysis template found with id {analysis_id} for membership {member_id}")
    expect_error(read, *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
