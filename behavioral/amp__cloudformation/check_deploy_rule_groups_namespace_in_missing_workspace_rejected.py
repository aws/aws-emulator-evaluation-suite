"""deploy-rule-groups-namespace-in-missing-workspace-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rule-groups-namespace-in-missing-workspace-rejected"
GROUP = "deploy"
SERVICES = ["amp", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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

_STACK_TIMEOUT_S = 600.0  # a workspace comes up within minutes, not seconds
# A well-formed workspace id no workspace in any account carries.
_ABSENT_WORKSPACE_ID = "ws-00000000-0000-4000-8000-000000000000"
_REJECTED = ("ResourceNotFoundException: Workspace not found.", "NotFound")
_WORKSPACE_ABSENT = ("ResourceNotFoundException", "Workspace not found.")

_RULES = (
    "groups:\n"
    "  - name: sim2real-missing-ws-group\n"
    "    rules:\n"
    "      - record: sim2real:up_max\n"
    "        expr: max(up)\n"
)


def _workspace_template(alias):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Workspace": {"Type": "AWS::APS::Workspace",
                                    "Properties": {"Alias": alias}}},
        "Outputs": {
            "WorkspaceId": {"Value": {"Fn::GetAtt": ["Workspace", "WorkspaceId"]}},
            "WorkspaceArn": {"Value": {"Fn::GetAtt": ["Workspace", "Arn"]}},
        },
    })


def _namespace_template(workspace_arn, ns_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Rules": {"Type": "AWS::APS::RuleGroupsNamespace", "Properties": {
            "Workspace": workspace_arn,
            "Name": ns_name,
            "Data": _RULES,
        }}},
        "Outputs": {"RulesArn": {"Value": {"Fn::GetAtt": ["Rules", "Arn"]}}},
    })


def _listed(amp, workspace_id, ns_name):
    rows = paginate(amp, "list_rule_groups_namespaces", "ruleGroupsNamespaces",
                    workspaceId=workspace_id, name=ns_name)
    return [r["arn"] for r in rows if r["name"] == ns_name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's AMP rule groups namespace naming a workspace that does not exist fails and rolls back.

    AMP refuses the create and no namespace exists, while the same template naming a real
    workspace deploys a namespace that AMP lists under that workspace.
    """
    cf = ctx.client("cloudformation")
    amp = ctx.client("amp")
    ns_name = ctx.unique_name("sim2real-rules-")
    ws_stack = ctx.unique_name("sim2real-cfnamp-nows-ws-")

    ws_id = create_stack(ctx, cf, ws_stack,
                         _workspace_template(ctx.unique_name("sim2real-cfnamp-nows-")))
    status = wait_stack(cf, ws_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"workspace stack ended {status!r}: {decisive_rows(stack_events(cf, ws_id))!r}"
    )
    ws_out = stack_outputs(cf, ws_id)
    partition = ws_id.split(":")[1]
    assert re.fullmatch(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        ws_out["WorkspaceId"]), (
        f"GetAtt WorkspaceId is not ws-<uuid>: {ws_out['WorkspaceId']!r}"
    )
    want_ws_arn = (f"arn:{partition}:aps:{ctx.region}:{ctx.account}:"
                   f"workspace/{ws_out['WorkspaceId']}")
    assert ws_out["WorkspaceArn"] == want_ws_arn, (
        f"GetAtt Arn {ws_out['WorkspaceArn']!r}, expected {want_ws_arn!r}"
    )
    absent_arn = (f"arn:{partition}:aps:{ctx.region}:{ctx.account}:"
                  f"workspace/{_ABSENT_WORKSPACE_ID}")

    # Positive control: the same namespace template, only Workspace naming a real one.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnamp-nows-good-"),
                           _namespace_template(ws_out["WorkspaceArn"], ns_name))
    status = wait_stack(cf, good_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_arn = stack_outputs(cf, good_id)["RulesArn"]
    listed = until(lambda: _listed(amp, ws_out["WorkspaceId"], ns_name), bool)
    assert listed == [good_arn], f"control namespace listed as {listed!r}, GetAtt {good_arn!r}"

    bad_stack = ctx.unique_name("sim2real-cfnamp-nows-bad-")
    bad_id = create_stack(ctx, cf, bad_stack, _namespace_template(absent_arn, ns_name))
    status = wait_stack(cf, bad_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Rules")
    got = handler_reason(reason, ctx.account, ns_name, bad_stack)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # Absence through AMP: the missing workspace holds nothing and the real one only the control.
    expect_error(lambda: amp.describe_rule_groups_namespace(
        workspaceId=_ABSENT_WORKSPACE_ID, name=ns_name), *_WORKSPACE_ABSENT)
    listed = _listed(amp, ws_out["WorkspaceId"], ns_name)
    assert listed == [good_arn], f"the real workspace lists {listed!r}, expected only the control"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
