"""deploy-aps-resource-policy-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-aps-resource-policy-round-trip-then-child-and-stack-delete"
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

_POLICY_GONE = ("ResourceNotFoundException", "Workspace resource policy not found.")
_WORKSPACE_GONE = ("ResourceNotFoundException", "Workspace not found")
_ACTIONS = ["aps:QueryMetrics", "aps:RemoteWrite"]


def _policy(principal, workspace_arn, sid):
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": sid, "Effect": "Allow", "Principal": {"AWS": principal},
                       "Action": _ACTIONS, "Resource": workspace_arn}],
    }


def _template(ws_alias, sid, with_policy=True):
    resources = {"Prom": {"Type": "AWS::APS::Workspace", "Properties": {"Alias": ws_alias}}}
    outputs = {"WorkspaceArn": {"Value": {"Fn::GetAtt": ["Prom", "Arn"]}},
               "WorkspaceId": {"Value": {"Fn::GetAtt": ["Prom", "WorkspaceId"]}}}
    if with_policy:
        doc = json.dumps(_policy("arn:${AWS::Partition}:iam::${AWS::AccountId}:root",
                                 "${Prom.Arn}", sid))
        resources["Sharing"] = {"Type": "AWS::APS::ResourcePolicy", "Properties": {
            "WorkspaceArn": {"Fn::GetAtt": ["Prom", "Arn"]},
            "PolicyDocument": {"Fn::Sub": doc},
        }}
        outputs["PolicyRef"] = {"Value": {"Ref": "Sharing"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _ids_with_alias(amp, alias):
    """Workspace ids ListWorkspaces returns for ``alias``, every page read."""
    return sorted(w["workspaceId"] for w in paginate(amp, "list_workspaces", "workspaces", alias=alias)
                  if w.get("alias") == alias)


_WS_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REVISION = re.compile(r"[1-9][0-9]*")  # revisionId is a decimal integer string


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation APS resource policy is the document DescribeResourcePolicy returns, ACTIVE.

    An update dropping it removes it from the still-live workspace; deleting the stack removes both.
    """
    cf = ctx.client("cloudformation")
    amp = ctx.client("amp")
    stack = ctx.unique_name("sim2real-cfnaps-rp-")
    ws_alias = ctx.unique_name("sim2real-cfnaps-rpws-")
    sid = "ShareWithOwnAccount"

    stack_id = create_stack(ctx, cf, stack, _template(ws_alias, sid))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    ws_id = out["WorkspaceId"]
    assert _WS_ID.fullmatch(ws_id), f"GetAtt WorkspaceId is not ws-<uuid> ({len(ws_id)} chars)"
    ws_arn = f"arn:{partition}:aps:{ctx.region}:{ctx.account}:workspace/{ws_id}"
    listed = until(lambda: _ids_with_alias(amp, ws_alias), bool)
    assert (listed, out["WorkspaceArn"], out["PolicyRef"]) == ([ws_id], ws_arn, ws_arn), (
        f"ListWorkspaces(alias) {listed!r}, workspace GetAtt Arn {out['WorkspaceArn']!r}, "
        f"policy Ref {out['PolicyRef']!r}, expected {ws_arn!r}"
    )

    described = until(lambda: amp.describe_resource_policy(workspaceId=ws_id),
                      lambda r: r["policyStatus"] == "ACTIVE")
    want = _policy(f"arn:{partition}:iam::{ctx.account}:root", ws_arn, sid)
    got = json.loads(described["policyDocument"])
    assert got == want, f"DescribeResourcePolicy document {got!r}, expected {want!r}"
    revision = described["revisionId"]
    assert _REVISION.fullmatch(revision), (
        f"revisionId is not a decimal integer string ({len(revision)} chars)"
    )

    # Child before parent: dropping only the policy leaves the workspace answering.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(ws_alias, sid, with_policy=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"policy-removing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: amp.describe_resource_policy(workspaceId=ws_id), timeout_s=180.0)
    expect_error(lambda: amp.describe_resource_policy(workspaceId=ws_id), *_POLICY_GONE)
    parent = amp.describe_workspace(workspaceId=ws_id)["workspace"]
    assert (parent.get("alias"), parent["status"]["statusCode"]) == (ws_alias, "ACTIVE"), (
        f"after dropping the policy the workspace reads {parent!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: amp.describe_workspace(workspaceId=ws_id), timeout_s=300.0)
    expect_error(lambda: amp.describe_workspace(workspaceId=ws_id), *_WORKSPACE_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
