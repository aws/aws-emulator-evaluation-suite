"""deploy-wellarchitected-review-template-round-trip-applies-notes-then-update-and-stack-delete."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wellarchitected-review-template-round-trip-applies-notes-then-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "wellarchitected"]

# CloudFormation helpers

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

    Grade the error afterwards; a success past the deadline fails.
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


# ---- Check-specific: the template, then run(). ----

_LENS = "wellarchitected"  # the AWS-owned Well-Architected Framework lens alias


def _template(name, description, notes):
    """One review template on the framework lens, carrying notes and a template-level tag."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Review": {"Type": "AWS::WellArchitected::ReviewTemplate", "Properties": {
            "TemplateName": name,
            "Description": description,
            "Lenses": [_LENS],
            "Notes": notes,
            "Tags": [{"Key": "sim2real-review", "Value": name}],
        }}},
        "Outputs": {
            "TemplateRef": {"Value": {"Ref": "Review"}},
            "TemplateArn": {"Value": {"Fn::GetAtt": ["Review", "TemplateArn"]}},
            "Owner": {"Value": {"Fn::GetAtt": ["Review", "Owner"]}},
            "UpdateStatus": {"Value": {"Fn::GetAtt": ["Review", "UpdateStatus"]}},
        },
    })


def _failures(cf, stack_id):
    """Each FAILED event's logical id and reason, to name why a stack operation ended badly."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _listed(wa, name):
    """The (TemplateArn, TemplateName) rows ListReviewTemplates holds under ``name``, every page."""
    rows, token = [], None
    while True:
        page = wa.list_review_templates(**({"NextToken": token} if token else {}))
        rows += [(t["TemplateArn"], t["TemplateName"]) for t in page.get("ReviewTemplates", [])
                 if t["TemplateName"] == name]
        token = page.get("NextToken")
        if not token:
            return rows


def _expect_not_found(fn, message, arn, account):
    """Assert ``fn()`` raises ResourceNotFoundException whose message, with the template ARN
    masked as <arn> and the account as <account>, equals ``message``."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        text = (err.get("Message") or "").replace(arn, "<arn>").replace(account, "<account>")
        got = (err.get("Code"), text)
        want = ("ResourceNotFoundException", message)
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected ResourceNotFoundException but the call succeeded: {result!r}")


def _delete_workload(wa, workload_id):
    try:
        wa.delete_workload(WorkloadId=workload_id, ClientRequestToken=str(uuid.uuid4()))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Well-Architected review template reads back through GetReviewTemplate and the
    template list, hands its notes to a workload created from it, updates in place, and is not
    found once the stack is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wellarchitected-reviewtemplate.html
    """
    cf = ctx.client("cloudformation")
    wa = ctx.client("wellarchitected")
    stack = ctx.unique_name("sim2real-cfnwa-rt-")
    name = ctx.unique_name("sim2real-cfnwa-rtt-")
    notes = "Review the receipts pipeline against the framework lens."

    stack_id = create_stack(ctx, cf, stack, _template(name, "Receipts pipeline review", notes))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = out["TemplateRef"]
    prefix = f"arn:{partition}:wellarchitected:{ctx.region}:{ctx.account}:review-template/"
    suffix = arn[len(prefix):]
    assert arn.startswith(prefix) and len(suffix) == 32 and set(suffix) <= set("0123456789abcdef"), (
        f"Ref is not a review template ARN of this account and Region: shape {len(arn)} chars"
    )
    assert out["TemplateArn"] == arn, "GetAtt TemplateArn differs from Ref"

    # Ref against the account's template list, filtered to the declared name.
    listed = until(lambda: _listed(wa, name), bool)
    assert listed == [(arn, name)], f"ListReviewTemplates holds {len(listed)} row(s) for the name"
    got = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"]
    seen = {k: got.get(k) for k in ("TemplateArn", "TemplateName", "Description", "Lenses", "Notes")}
    want = {"TemplateArn": arn, "TemplateName": name, "Description": "Receipts pipeline review",
            "Lenses": [_LENS], "Notes": notes}
    assert seen == want, f"GetReviewTemplate {seen!r}, expected {want!r}"
    assert got.get("Owner") == ctx.account and out["Owner"] == got["Owner"], (
        "GetAtt Owner and the template's Owner are not this account"
    )
    assert out["UpdateStatus"] == got.get("UpdateStatus"), (
        f"GetAtt UpdateStatus {out['UpdateStatus']!r} != service {got.get('UpdateStatus')!r}"
    )
    tag_map = wa.list_tags_for_resource(WorkloadArn=arn).get("Tags", {})
    assert tag_map.get("sim2real-review") == name, f"template tags {sorted(tag_map)!r}"

    # The template's use: a workload created from it carries the template's notes.
    workload_id = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-cfnwa-rtw-"),
        Description="Workload created from a review template",
        Environment="PREPRODUCTION", AwsRegions=[ctx.region], Lenses=[_LENS],
        ReviewOwner="Jane Doe",
        ReviewTemplateArns=[arn], ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": stack},
    )["WorkloadId"]
    ctx.on_cleanup(lambda w=workload_id: _delete_workload(wa, w))
    assert re.fullmatch(r"[0-9a-f]{32}", workload_id), (
        f"WorkloadId is not 32 lowercase hex characters: shape {len(workload_id)} chars"
    )
    workload = wa.get_workload(WorkloadId=workload_id)["Workload"]
    assert workload.get("Notes") == notes, f"workload notes {workload.get('Notes')!r}"
    _delete_workload(wa, workload_id)

    # In place: a new description and notes keep the same template ARN.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(name, "Receipts pipeline review v2", "Second pass."))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}: {_failures(cf, stack_id)!r}"
    assert stack_outputs(cf, stack_id)["TemplateRef"] == arn, (
        "the in-place update replaced the template"
    )
    after = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"]
    seen = (after.get("Description"), after.get("Notes"))
    assert seen == ("Receipts pipeline review v2", "Second pass."), f"after update {seen!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: wa.get_review_template(TemplateArn=arn))
    _expect_not_found(
        lambda: wa.get_review_template(TemplateArn=arn),
        "[ResourceNotFound] No Review Template with ARN <arn> was found in account <account>.",
        arn, ctx.account)
    # UpdateReviewTemplate words its not-found differently from GetReviewTemplate.
    _expect_not_found(
        lambda: wa.update_review_template(TemplateArn=arn, Notes="after delete"),
        "[ResourceNotFound] No review template with ARN <arn> was found.",
        arn, ctx.account)
    left = until(lambda: _listed(wa, name), lambda r: r == [])
    assert left == [], f"the deleted template is still listed {len(left)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
