"""deploy-rex-deleted-index-create-view-rejected-until-recreated."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rex-deleted-index-create-view-rejected-until-recreated"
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


# ---- Check-specific: the templates, then run(). ----

_STACK_FILTER = {"FilterString": "resourcetype:cloudformation:stack"}
_NO_INDEX = ("ResourceNotFoundException", "No index found for the account.")
# A view call in a Region with no live index.
_VIEW_UNAUTHORIZED = ("UnauthorizedException", "Unauthorized")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _marker_template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    })


def _index_template(round_label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"RegionIndex": {
            "Type": "AWS::ResourceExplorer2::Index",
            "Properties": {"Type": "LOCAL", "Tags": {"sim2real-round": round_label}},
        }},
        "Outputs": {"IndexArn": {"Value": {"Fn::GetAtt": ["RegionIndex", "Arn"]}}},
    })


def _index_state(rex):
    """GetIndex's State, or None when the Region has never held an index."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) == _NO_INDEX:
            return None
        raise


def _listed(rex, **kw):
    """(ViewArn answered, every cloudformation:stack ARN) across all ListResources pages."""
    arns, view_arns, token = set(), set(), None
    while True:
        page = rex.list_resources(Filters=_STACK_FILTER, MaxResults=100,
                                  **({"NextToken": token} if token else {}), **kw)
        arns.update(r["Arn"] for r in page["Resources"])
        view_arns.add(page["ViewArn"])
        token = page.get("NextToken")
        if not token:
            return view_arns, arns


def _assert_stack_id(ctx, stack_id, name):
    """A StackId is the stack ARN of ``name`` in this Region and account, ending in a UUID."""
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(name)}/{_UUID}", stack_id), f"CreateStack returned StackId {stack_id!r}"


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 120.0))


def _deploy_index(ctx, cf, rex, round_label):
    """Deploy a LOCAL index stack, wait until GetIndex reads it ACTIVE; return (stack id, ARN)."""
    name = ctx.unique_name("sim2real-cfnrex-gap-idx-")
    stack_id = create_stack(ctx, cf, name, _index_template(round_label))
    _assert_stack_id(ctx, stack_id, name)
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 600.0))
    assert status == "CREATE_COMPLETE", (
        f"index stack {round_label} ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    arn = stack_outputs(cf, stack_id)["IndexArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:index/{_UUID}",
        arn), f"the {round_label} stack's IndexArn output reads {arn!r}"
    index = until(lambda: rex.get_index(), lambda i: i["State"] == "ACTIVE",
                  timeout_s=_budget(ctx, 300.0))
    assert (index["Arn"], index["Type"]) == (arn, "LOCAL"), (
        f"GetIndex after the {round_label} stack reads {index['Arn']!r} {index['Type']!r}, "
        f"expected the stack's index {arn!r} LOCAL"
    )
    return stack_id, arn


def _view_arns(rex):
    return set(paginate(rex, "list_views", "Views"))


def _create_view(ctx, rex, name):
    """CreateView of ``name`` serving cloudformation:stack; its delete is registered first."""
    holder = {}

    def _undo():
        # A view its index took with it is no longer listed, and DeleteView would be refused.
        if holder.get("arn") in _view_arns(rex):
            try:
                rex.delete_view(ViewArn=holder["arn"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

    ctx.on_cleanup(_undo)
    holder["arn"] = rex.create_view(ViewName=name, Filters=_STACK_FILTER,
                                    Tags={"sim2real": name})["View"]["ViewArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/"
        rf"{re.escape(name)}/{_UUID}", holder["arn"]), f"CreateView returned {holder['arn']!r}"
    return holder["arn"]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """With the Region's index deleted, CreateView is refused and the index's views are gone.

    ListResources still lists through the AWS service view; a recreated index accepts the view again.
    """
    cf = ctx.client("cloudformation")
    rex = ctx.client("resource-explorer-2")

    # The index is a per-Region singleton: the Region starts with none, or only a deleted one.
    prior = _index_state(rex)
    assert prior in (None, "DELETED"), f"the Region already holds a live index: {prior!r}"
    # Runs last: a stack delete can return while its index is still DELETING.
    ctx.on_cleanup(lambda: until(lambda: _index_state(rex), lambda s: s in (None, "DELETED"),
                                 timeout_s=180.0))

    marker_name = ctx.unique_name("sim2real-cfnrex-gap-mark-")
    marker_id = create_stack(ctx, cf, marker_name, _marker_template())
    _assert_stack_id(ctx, marker_id, marker_name)
    status = wait_stack(cf, marker_id)
    assert status == "CREATE_COMPLETE", f"marker stack ended {status!r}"

    # Positive control: under the first index a view is created and serves the marker stack.
    first_id, first_arn = _deploy_index(ctx, cf, rex, "first")
    first_view = _create_view(ctx, rex, ctx.unique_name("sim2real-cfnrex-gap-v1-"))
    views, _ = until(lambda: _listed(rex, ViewArn=first_view),
                         lambda got: marker_id in got[1], timeout_s=_budget(ctx, 420.0))
    assert views == {first_view}, f"ListResources by the view answered ViewArn {views!r}"

    # Break: delete the index with its stack; the Region keeps only a DELETED record.
    delete_stack(cf, first_id)
    gone = until(lambda: rex.get_index(), lambda i: i["State"] == "DELETED",
                 timeout_s=_budget(ctx, 300.0))
    assert gone["Arn"] == first_arn, (
        f"GetIndex after the delete reads {gone['Arn']!r}, expected the first index {first_arn!r}"
    )
    # Deleting the index deletes its views; a read of one is refused.
    until(lambda: _view_arns(rex), lambda arns: first_view not in arns,
          timeout_s=_budget(ctx, 300.0))
    expect_error(lambda: rex.get_view(ViewArn=first_view), *_VIEW_UNAUTHORIZED)

    gap_name = ctx.unique_name("sim2real-cfnrex-gap-v2-")
    expect_error(lambda: rex.create_view(ViewName=gap_name, Filters=_STACK_FILTER,
                                         Tags={"sim2real": gap_name}),
                 *_VIEW_UNAUTHORIZED,
                 undo=lambda r: ctx.on_cleanup(lambda a=r["View"]["ViewArn"]:
                                               rex.delete_view(ViewArn=a)))
    names = {v.rsplit("/", 2)[1] for v in _view_arns(rex)}
    assert gap_name not in names, f"the refused view {gap_name!r} is listed: {sorted(names)!r}"

    # Without an index, ListResources lists through an AWS service view the account can read.
    service_views = set(paginate(rex, "list_service_views", "ServiceViews"))
    views, _ = until(lambda: _listed(rex), lambda got: marker_id in got[1],
                         timeout_s=_budget(ctx, 300.0))
    assert views and views <= service_views, (
        f"ListResources with no index answered ViewArn {views!r}; service views {service_views!r}"
    )
    served = rex.get_service_view(ServiceViewArn=sorted(views)[0])["View"]
    assert served["ServiceViewArn"] == sorted(views)[0], f"GetServiceView read {served!r}"

    # Restore: a new index under a new ARN, and the identical CreateView now succeeds and serves.
    _second_id, second_arn = _deploy_index(ctx, cf, rex, "second")
    assert second_arn != first_arn, (
        f"the recreated index reuses the deleted index ARN {first_arn!r}"
    )
    second_view = _create_view(ctx, rex, gap_name)
    views, _ = until(lambda: _listed(rex, ViewArn=second_view),
                         lambda got: marker_id in got[1], timeout_s=_budget(ctx, 420.0))
    assert views == {second_view}, f"ListResources by the new view answered ViewArn {views!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
