"""deploy-rex-view-reads-back-filters-update-in-place-then-gone-when-dropped."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rex-view-reads-back-filters-update-in-place-then-gone-when-dropped"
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


def until(fn, done, timeout_s=90.0, interval_s=2.0):
    """Poll ``fn()`` every ``interval_s`` until ``done(result)`` (an eventually consistent list).

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(interval_s)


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

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _template(view_name, queue_name, topic_name, filter_string, with_view=True):
    resources = {
        "RegionIndex": {"Type": "AWS::ResourceExplorer2::Index", "Properties": {"Type": "LOCAL"}},
        "SearchedQueue": {"Type": "AWS::SQS::Queue", "DependsOn": "RegionIndex",
                          "Properties": {"QueueName": queue_name}},
        "SearchedTopic": {"Type": "AWS::SNS::Topic", "DependsOn": "RegionIndex",
                          "Properties": {"TopicName": topic_name}},
    }
    outputs = {
        "QueueArn": {"Value": {"Fn::GetAtt": ["SearchedQueue", "Arn"]}},
        "TopicArn": {"Value": {"Ref": "SearchedTopic"}},
    }
    if with_view:
        resources["QueueView"] = {
            "Type": "AWS::ResourceExplorer2::View",
            "DependsOn": "RegionIndex",
            "Properties": {
                "ViewName": view_name,
                "Filters": {"FilterString": filter_string},
                "IncludedProperties": [{"Name": "tags"}],
                "Tags": {"sim2real-view": view_name},
            },
        }
        outputs["ViewRef"] = {"Value": {"Ref": "QueueView"}}
        outputs["ViewArn"] = {"Value": {"Fn::GetAtt": ["QueueView", "ViewArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _user_tags(tag_map):
    """The tags without the aws: system tags CloudFormation may add."""
    return {k: v for k, v in (tag_map or {}).items() if not k.startswith("aws:")}


def _searched(rex, view_arn, stack):
    """``(ViewArn, sorted ARNs)`` Search returns through the view for the stack's own tag."""
    pages = rex.get_paginator("search").paginate(
        QueryString=f"tag:sim2real={stack}", ViewArn=view_arn)
    answered, arns = set(), []
    for page in pages:
        answered.add(page["ViewArn"])
        arns.extend(r["Arn"] for r in page.get("Resources", []))
    return sorted(answered), sorted(arns)


def _index_state(rex):
    """GetIndex's State, or None when the Region has never held an index."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == "No index found for the account.":
            return None
        raise


# The Region holds at most one index; a failure on the prior-index assertion is the
# environment, not the target.
@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """A stack's view reads back through GetView and ListViews; Search through it returns only the
    stack's resources its filter admits. A filter update keeps the ARN and moves Search to the newly
    admitted resource; an update dropping the view leaves GetView refusing its ARN.
    """
    cf = ctx.client("cloudformation")
    rex = ctx.client("resource-explorer-2")
    stack = ctx.unique_name("sim2real-cfnrex-view-")
    view_name = ctx.unique_name("sim2real-cfnrex-v-")
    queue_name = ctx.unique_name("sim2real-cfnrex-q-")
    topic_name = ctx.unique_name("sim2real-cfnrex-t-")

    prior = _index_state(rex)
    assert prior in (None, "DELETED"), f"the Region already holds a live index: {prior!r}"

    stack_id = create_stack(ctx, cf, stack, _template(view_name, queue_name, topic_name,
                                                    "resourcetype:sqs:queue"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    ref = out["ViewRef"]
    prefix = f"arn:{partition}:resource-explorer-2:{ctx.region}:{ctx.account}:view/{view_name}/"
    assert ref.startswith(prefix) and _UUID.match(ref[len(prefix):]), f"view Ref {ref!r}"
    assert out["ViewArn"] == ref, f"GetAtt ViewArn {out['ViewArn']!r} != Ref {ref!r}"

    listed = until(lambda: [a for a in paginate(rex, "list_views", "Views") if a == ref], bool)
    assert listed == [ref], f"ListViews entries for the Ref: {listed!r}"
    got = rex.get_view(ViewArn=ref)
    view = got["View"]
    want = {
        "ViewArn": ref,
        "Owner": ctx.account,
        "Scope": f"arn:{partition}:iam::{ctx.account}:root",
        "Filters": {"FilterString": "resourcetype:sqs:queue"},
        "IncludedProperties": [{"Name": "tags"}],
    }
    assert {k: view.get(k) for k in want} == want, f"GetView {view!r}"
    assert _user_tags(got.get("Tags")) == {"sim2real": stack, "sim2real-view": view_name}, (
        f"GetView tags {got.get('Tags')!r}"
    )

    # The view's use: of the stack's tagged queue, topic and view, the filter admits the queue.
    queue_arn, topic_arn = out["QueueArn"], out["TopicArn"]
    found = until(lambda: _searched(rex, ref, stack), lambda r: r[1] == [queue_arn],
                  timeout_s=600.0, interval_s=10.0)
    assert found == ([ref], [queue_arn]), f"Search through the view {found!r}"

    # Filters update without interruption: the same view ARN carries the new filter.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(view_name, queue_name, topic_name,
                                           "resourcetype:sns:topic"),
                    Tags=[{"Key": "sim2real", "Value": stack}])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"filter update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["ViewRef"] == ref, "the filter update replaced the view"
    updated = until(lambda: rex.get_view(ViewArn=ref)["View"],
                    lambda v: v["Filters"]["FilterString"] == "resourcetype:sns:topic")
    assert updated["IncludedProperties"] == [{"Name": "tags"}], f"GetView {updated!r}"
    # The same Search now admits the topic, and the queue the old filter admitted is gone from it.
    moved = until(lambda: _searched(rex, ref, stack), lambda r: r[1] == [topic_arn],
                  timeout_s=600.0, interval_s=10.0)
    assert moved == ([ref], [topic_arn]), f"Search through the updated view {moved!r}"

    # Child before parent: dropping the view removes it while the index stays ACTIVE.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(view_name, queue_name, topic_name, "", with_view=False),
                    Tags=[{"Key": "sim2real", "Value": stack}])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"view-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: rex.get_view(ViewArn=ref))
    expect_error(lambda: rex.get_view(ViewArn=ref), *_GONE_VIEW)
    state = until(lambda: rex.get_index()["State"], lambda st: st == "ACTIVE", timeout_s=300.0)
    assert state == "ACTIVE", f"the index did not stay ACTIVE: {state!r}"
    remaining = until(lambda: [a for a in paginate(rex, "list_views", "Views") if a == ref],
                      lambda rows: not rows)
    assert remaining == [], f"ListViews still lists the dropped view: {remaining!r}"

    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
