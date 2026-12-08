"""deploy-aps-workspace-round-trip-then-alias-update-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-aps-workspace-round-trip-then-alias-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["amp", "cloudformation"]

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

_GONE = ("ResourceNotFoundException", "Workspace not found")
_RETENTION_DAYS = 45


def _template(alias, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Prom": {"Type": "AWS::APS::Workspace", "Properties": {
            "Alias": alias,
            "WorkspaceConfiguration": {"RetentionPeriodInDays": _RETENTION_DAYS},
            "Tags": [{"Key": "sim2real-ws-label", "Value": label}],
        }}},
        "Outputs": {
            "Ref": {"Value": {"Ref": "Prom"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Prom", "Arn"]}},
            "Id": {"Value": {"Fn::GetAtt": ["Prom", "WorkspaceId"]}},
            "Endpoint": {"Value": {"Fn::GetAtt": ["Prom", "PrometheusEndpoint"]}},
        },
    })


def _ids_with_alias(amp, alias):
    """Workspace ids ListWorkspaces returns for ``alias``, every page read."""
    return sorted(w["workspaceId"] for w in paginate(amp, "list_workspaces", "workspaces", alias=alias)
                  if w.get("alias") == alias)


_WS_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation APS workspace matches DescribeWorkspace, its list entry and configuration.

    An Alias change updates the same workspace in place, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    amp = ctx.client("amp")
    stack = ctx.unique_name("sim2real-cfnaps-ws-")
    alias = ctx.unique_name("sim2real-cfnaps-ws-a-")
    renamed = ctx.unique_name("sim2real-cfnaps-ws-b-")

    stack_id = create_stack(ctx, cf, stack, _template(alias, "first"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    ws_id = out["Id"]
    assert _WS_ID.fullmatch(ws_id), f"GetAtt WorkspaceId is not ws-<uuid> ({len(ws_id)} chars)"
    arn = f"arn:{partition}:aps:{ctx.region}:{ctx.account}:workspace/{ws_id}"

    # The workspace id from an independent list by alias, never only a read keyed by the outputs.
    listed = until(lambda: _ids_with_alias(amp, alias), bool)
    assert listed == [ws_id], f"ListWorkspaces(alias) found {listed!r}, GetAtt WorkspaceId {ws_id!r}"
    ws = until(lambda: amp.describe_workspace(workspaceId=ws_id)["workspace"],
               lambda w: w["status"]["statusCode"] == "ACTIVE")
    assert (out["Ref"], out["Arn"], ws["arn"]) == (arn, arn, arn), (
        f"Ref {out['Ref']!r}, GetAtt Arn {out['Arn']!r}, DescribeWorkspace arn {ws['arn']!r}, "
        f"expected {arn!r}"
    )
    # The endpoint host is the target's own; its path names this workspace.
    endpoint = ws.get("prometheusEndpoint") or ""
    assert out["Endpoint"] == endpoint and endpoint.startswith("https://") and endpoint.endswith(
        f"/workspaces/{ws_id}/"), (
        f"GetAtt PrometheusEndpoint {out['Endpoint']!r}, described {endpoint!r}"
    )
    assert ws.get("alias") == alias, f"described alias {ws.get('alias')!r}, expected {alias!r}"
    want_tags = {"sim2real": stack, "sim2real-ws-label": "first",
                 "aws:cloudformation:stack-name": stack, "aws:cloudformation:logical-id": "Prom",
                 "aws:cloudformation:stack-id": stack_id}
    assert ws.get("tags") == want_tags, (
        f"workspace tags {ws.get('tags')!r}"
    )
    conf = until(lambda: amp.describe_workspace_configuration(workspaceId=ws_id)
                 ["workspaceConfiguration"], lambda c: c["status"]["statusCode"] == "ACTIVE")
    assert conf.get("retentionPeriodInDays") == _RETENTION_DAYS, (
        f"retentionPeriodInDays {conf.get('retentionPeriodInDays')!r}, expected {_RETENTION_DAYS}"
    )

    # Alias and tag are no-interruption properties: the same workspace id carries the new values.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(renamed, "second"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"alias update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["Id"] == ws_id, "the alias update replaced the workspace"
    moved = until(lambda: (_ids_with_alias(amp, renamed), _ids_with_alias(amp, alias)),
                  lambda r: r == ([ws_id], []))
    assert moved == ([ws_id], []), f"lists by new and old alias {moved!r}"
    after = until(lambda: amp.describe_workspace(workspaceId=ws_id)["workspace"],
                  lambda w: w.get("tags", {}).get("sim2real-ws-label") == "second")
    assert (after.get("alias"), after["createdAt"]) == (renamed, ws["createdAt"]), (
        f"after update alias {after.get('alias')!r}, createdAt {after['createdAt']!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: amp.describe_workspace(workspaceId=ws_id), timeout_s=300.0)
    expect_error(lambda: amp.describe_workspace(workspaceId=ws_id), *_GONE)
    gone = until(lambda: _ids_with_alias(amp, renamed), lambda r: r == [])
    assert gone == [], f"ListWorkspaces still lists the deleted workspace: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
