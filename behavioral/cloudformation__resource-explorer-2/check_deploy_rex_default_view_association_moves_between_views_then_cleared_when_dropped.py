"""deploy-rex-default-view-association-moves-between-views-then-cleared-when-dropped."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rex-default-view-association-moves-between-views-then-cleared-when-dropped"
GROUP = "deploy"
SERVICES = ["cloudformation", "resource-explorer-2"]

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

# Resource Explorer refuses a read of a deleted view's ARN as Unauthorized, not NotFound.
_GONE_VIEW = ("UnauthorizedException", "Unauthorized")


def _template(names, default=None):
    """An index, two views named ``names`` and, when ``default`` names one, its association."""
    resources = {"RegionIndex": {
        "Type": "AWS::ResourceExplorer2::Index", "Properties": {"Type": "LOCAL"},
    }}
    outputs = {}
    for logical, name in zip(("ViewOne", "ViewTwo"), names):
        resources[logical] = {
            "Type": "AWS::ResourceExplorer2::View", "DependsOn": "RegionIndex",
            "Properties": {"ViewName": name, "Tags": {"sim2real-view": name}},
        }
        outputs[logical] = {"Value": {"Ref": logical}}
    if default is not None:
        resources["RegionDefault"] = {
            "Type": "AWS::ResourceExplorer2::DefaultViewAssociation",
            "Properties": {"ViewArn": {"Ref": default}},
        }
        outputs["DefaultRef"] = {"Value": {"Ref": "RegionDefault"}}
        outputs["DefaultPrincipal"] = {
            "Value": {"Fn::GetAtt": ["RegionDefault", "AssociatedAwsPrincipal"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _index_state(rex):
    """GetIndex's State, or None when the Region has never held an index."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == "No index found for the account.":
            return None
        raise


def _update(cf, stack_id, stack, body):
    cf.update_stack(StackName=stack_id, TemplateBody=body,
                    Tags=[{"Key": "sim2real", "Value": stack}])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )


# The Region holds at most one index; a failure on the prior-index assertion is the
# environment, not the target.
@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """A stack's default view association reads back through GetDefaultView and steers Search.

    Repointing it moves the default to the other view; dropping it leaves the Region with none.
    """
    cf = ctx.client("cloudformation")
    rex = ctx.client("resource-explorer-2")
    stack = ctx.unique_name("sim2real-cfnrex-dva-")
    names = (ctx.unique_name("sim2real-cfnrex-d1-"), ctx.unique_name("sim2real-cfnrex-d2-"))

    prior = _index_state(rex)
    assert prior in (None, "DELETED"), f"the Region already holds a live index: {prior!r}"

    stack_id = create_stack(ctx, cf, stack, _template(names, default="ViewOne"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    one, two = out["ViewOne"], out["ViewTwo"]
    # Ref and the read-only GetAtt both name the principal the default belongs to: the account.
    assert (out["DefaultRef"], out["DefaultPrincipal"]) == (ctx.account, ctx.account), (
        f"Ref {out['DefaultRef']!r} / AssociatedAwsPrincipal {out['DefaultPrincipal']!r}"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="RegionDefault"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == ctx.account, f"PhysicalResourceId {physical!r}"
    listed = until(lambda: sorted(a for a in paginate(rex, "list_views", "Views")
                                  if a in (one, two)), lambda v: len(v) == 2)
    assert listed == sorted((one, two)), f"ListViews entries for the views: {listed!r}"

    default = until(lambda: rex.get_default_view().get("ViewArn"), lambda v: v == one)
    assert default == one, f"GetDefaultView {default!r}"
    # The association's use: Search naming no view answers under the default view.
    searched = rex.search(QueryString="", MaxResults=5)
    assert searched["ViewArn"] == one, f"Search with no view answered under {searched['ViewArn']!r}"

    # ViewArn updates without interruption: the default moves to the second view.
    _update(cf, stack_id, stack, _template(names, default="ViewTwo"))
    default = until(lambda: rex.get_default_view().get("ViewArn"), lambda v: v == two)
    assert default == two, f"GetDefaultView after repointing {default!r}"
    searched = rex.search(QueryString="", MaxResults=5)
    assert searched["ViewArn"] == two, f"Search after repointing answered {searched['ViewArn']!r}"

    # Dropping only the association clears the default while both views still answer.
    _update(cf, stack_id, stack, _template(names))
    cleared = until(lambda: rex.get_default_view(), lambda r: "ViewArn" not in r)
    cleared.pop("ResponseMetadata", None)
    assert cleared == {}, f"GetDefaultView after dropping the association {cleared!r}"
    alive = [rex.get_view(ViewArn=a)["View"]["ViewArn"] for a in (one, two)]
    assert alive == [one, two], f"GetView of the two views {alive!r}"

    delete_stack(cf, stack_id)
    # The stack delete removes both views: a read of either ARN is refused as Unauthorized.
    for arn in (one, two):
        until_raises(lambda a=arn: rex.get_view(ViewArn=a))
        expect_error(lambda a=arn: rex.get_view(ViewArn=a), *_GONE_VIEW)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
