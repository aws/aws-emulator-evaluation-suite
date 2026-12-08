"""deploy-appstream-entitlement-round-trip-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-entitlement-round-trip-update-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["appstream", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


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

_ATTRS = [{"Name": "department", "Value": "research"}]


def _template(app_stack, entitlement, visibility, description, with_entitlement=True):
    resources = {"AppStack": {"Type": "AWS::AppStream::Stack", "Properties": {
        "Name": app_stack,
        "Description": "sim2real entitlement parent",
    }}}
    outputs = {"AppStackRef": {"Value": {"Ref": "AppStack"}}}
    if with_entitlement:
        resources["Entitlement"] = {"Type": "AWS::AppStream::Entitlement", "Properties": {
            "Name": entitlement,
            "StackName": {"Ref": "AppStack"},
            "Description": description,
            "AppVisibility": visibility,
            "Attributes": _ATTRS,
        }}
        outputs["EntitlementRef"] = {"Value": {"Ref": "Entitlement"}}
        outputs["CreatedTime"] = {"Value": {"Fn::GetAtt": ["Entitlement", "CreatedTime"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _listed_entitlements(appstream, app_stack):
    """Every entitlement DescribeEntitlements lists for ``app_stack``, across all pages."""
    found, kw = [], {"StackName": app_stack}
    while True:
        page = appstream.describe_entitlements(**kw)
        found.extend(page.get("Entitlements", []))
        if not page.get("NextToken"):
            return found
        kw["NextToken"] = page["NextToken"]


def _own(appstream, app_stack, entitlement):
    return [e for e in _listed_entitlements(appstream, app_stack) if e["Name"] == entitlement]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _failures(events):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


def _view(e):
    return {k: e.get(k) for k in ("Name", "StackName", "Description", "AppVisibility")} | {
        "Attributes": sorted((a["Name"], a["Value"]) for a in e.get("Attributes", []))}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation AppStream entitlement reads back through DescribeEntitlements on its stack.

    Ref, CreatedTime and every property match; an in-place update keeps CreatedTime, dropping the
    entitlement leaves the parent stack, and deleting the stack removes the AppStream stack.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    cfn_name = ctx.unique_name("sim2real-cfnasent-")
    app_stack = ctx.unique_name("sim2real-asent-stk-")
    ent = ctx.unique_name("sim2real-asent-e-")

    stack_id = create_stack(ctx, cf, cfn_name, _template(app_stack, ent, "ALL", "first cut"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["AppStackRef"] == app_stack, f"AppStream stack Ref {out['AppStackRef']!r}"
    assert out["EntitlementRef"] == f"{app_stack}|{ent}", (
        f"entitlement Ref {out['EntitlementRef']!r}, expected StackName|Name"
    )

    # The Ref is checked against the stack's listing, never only a read keyed by the Ref.
    own = until(lambda: _own(appstream, app_stack, ent), bool)
    assert len(own) == 1, f"DescribeEntitlements lists {len(own)} entries named like ours"
    want = {"Name": ent, "StackName": app_stack, "Description": "first cut",
            "AppVisibility": "ALL", "Attributes": sorted((a["Name"], a["Value"]) for a in _ATTRS)}
    assert _view(own[0]) == want, f"entitlement reads {_view(own[0])!r}, expected {want!r}"
    created = own[0]["CreatedTime"]
    got_created = datetime.fromisoformat(out["CreatedTime"].replace("Z", "+00:00"))
    assert got_created == created, (
        f"GetAtt CreatedTime {out['CreatedTime']!r} is not the service's {created.isoformat()!r}"
    )

    # In-place update: same entitlement (CreatedTime), new visibility and description.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(app_stack, ent, "ASSOCIATED", "second cut"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    want_upd = want | {"Description": "second cut", "AppVisibility": "ASSOCIATED"}
    upd = until(lambda: _own(appstream, app_stack, ent),
                lambda r: len(r) == 1 and _view(r[0]) == want_upd)
    assert upd[0]["CreatedTime"] == created, (
        f"CreatedTime moved from {created.isoformat()!r} to {upd[0]['CreatedTime'].isoformat()!r}"
    )

    # Child before parent: dropping the entitlement leaves the AppStream stack answering.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(app_stack, ent, "ASSOCIATED", "second cut", False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"entitlement-dropping update ended {status!r}"
    parent = appstream.describe_stacks(Names=[app_stack])["Stacks"]
    assert [s["Name"] for s in parent] == [app_stack], f"parent reads {parent!r}"
    ent_gone = ("EntitlementNotFoundException", "The requested entitlement does not exist.")
    expect_error(lambda: appstream.describe_entitlements(StackName=app_stack, Name=ent), *ent_gone)
    assert _own(appstream, app_stack, ent) == [], "the dropped entitlement is still listed"

    delete_stack(cf, stack_id)
    until_raises(lambda: appstream.describe_stacks(Names=[app_stack]))
    got = _refusal(lambda: appstream.describe_stacks(Names=[app_stack]))
    got = (got[0], masked(got[1], ctx.account, app_stack))
    stack_gone = ("ResourceNotFoundException", "The stack <name> for account <account> does not exist.")
    assert got == stack_gone, f"deleted AppStream stack read {got!r}, expected {stack_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
