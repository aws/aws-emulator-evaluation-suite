"""deploy-aps-anomaly-detector-unaggregated-query-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-aps-anomaly-detector-unaggregated-query-rejected"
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

_REJECTED = (
    "ValidationException: Unsupported PromQL expression for RandomCutForest, "
    "expression's root must be a supported aggregation operator",
    "InvalidRequest",
)
_WORKSPACE_GONE = ("ResourceNotFoundException", "Workspace not found")
_GOOD_QUERY = "avg(rate(sim2real_queue_depth_total[10m]))"
_BAD_QUERY = "rate(sim2real_queue_depth_total[10m])"


def _workspace_template(ws_alias):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Prom": {"Type": "AWS::APS::Workspace", "Properties": {"Alias": ws_alias}}},
        "Outputs": {"Arn": {"Value": {"Fn::GetAtt": ["Prom", "Arn"]}},
                    "Id": {"Value": {"Fn::GetAtt": ["Prom", "WorkspaceId"]}}},
    })


def _detector_template(workspace_arn, alias, query):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Detector": {"Type": "AWS::APS::AnomalyDetector", "Properties": {
            "Workspace": workspace_arn,
            "Alias": alias,
            "Configuration": {"RandomCutForest": {"Query": query}},
        }}},
        "Outputs": {"Arn": {"Value": {"Fn::GetAtt": ["Detector", "Arn"]}}},
    })


def _arns_with_alias(amp, ws_id, alias):
    """Detector ARNs ListAnomalyDetectors returns for ``alias`` in the workspace, every page."""
    return sorted(d["arn"] for d in paginate(amp, "list_anomaly_detectors", "anomalyDetectors",
                                             workspaceId=ws_id, alias=alias)
                  if d.get("alias") == alias)


_WS_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_AD_ID = re.compile(r"ad-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation anomaly detector whose query has no aggregation root fails and rolls back.

    The handler refuses it and no detector exists, while the same template with avg(...) deploys.
    """
    cf = ctx.client("cloudformation")
    amp = ctx.client("amp")
    ws_alias = ctx.unique_name("sim2real-cfnaps-q-ws-")
    good_alias = ctx.unique_name("sim2real-cfnaps-q-good-")
    bad_alias = ctx.unique_name("sim2real-cfnaps-q-bad-")

    ws_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnaps-q-wsstack-"),
                            _workspace_template(ws_alias))
    status = wait_stack(cf, ws_stack, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"workspace stack ended {status!r}: {decisive_rows(stack_events(cf, ws_stack))!r}"
    )
    ws = stack_outputs(cf, ws_stack)
    partition = ws_stack.split(":")[1]
    assert _WS_ID.fullmatch(ws["Id"]), (
        f"GetAtt WorkspaceId is not ws-<uuid> ({len(ws['Id'])} chars)"
    )
    ws_arn = f"arn:{partition}:aps:{ctx.region}:{ctx.account}:workspace/{ws['Id']}"
    assert ws["Arn"] == ws_arn, "GetAtt Arn is not the workspace ARN built from its id"

    # Positive control: the same detector template with an aggregated query.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnaps-q-goodstack-"),
                           _detector_template(ws["Arn"], good_alias, _GOOD_QUERY))
    status = wait_stack(cf, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_arn = stack_outputs(cf, good_id)["Arn"]
    good_detector = good_arn.rsplit("/", 1)[-1]
    assert _AD_ID.fullmatch(good_detector), "the control DetectorArn does not end in ad-<uuid>"
    want_arn = (f"arn:{partition}:aps:{ctx.region}:{ctx.account}:anomalydetector/"
                f"{ws['Id']}/{good_detector}")
    assert good_arn == want_arn, "the control GetAtt Arn is not a detector ARN of the workspace"
    listed = until(lambda: _arns_with_alias(amp, ws["Id"], good_alias), bool)
    assert listed == [good_arn], f"control detector listed {listed!r}, GetAtt Arn {good_arn!r}"
    query = amp.describe_anomaly_detector(
        workspaceId=ws["Id"], anomalyDetectorId=good_detector
    )["anomalyDetector"]["configuration"]["randomCutForest"]["query"]
    assert query == _GOOD_QUERY, f"control detector query {query!r}"

    bad_name = ctx.unique_name("sim2real-cfnaps-q-badstack-")
    bad_id = create_stack(ctx, cf, bad_name, _detector_template(ws["Arn"], bad_alias, _BAD_QUERY))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Detector")
    got = handler_reason(reason, ctx.account, bad_alias, ws["Id"])
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The refused create left no detector in the workspace, which still holds the control.
    assert _arns_with_alias(amp, ws["Id"], bad_alias) == [], "the refused detector is listed"
    still = _arns_with_alias(amp, ws["Id"], good_alias)
    assert still == [good_arn], f"control detector after the refusal: {still!r}"

    delete_stack(cf, bad_id)
    delete_stack(cf, good_id)
    delete_stack(cf, ws_stack)
    until_raises(lambda: amp.describe_workspace(workspaceId=ws["Id"]), timeout_s=300.0)
    expect_error(lambda: amp.describe_workspace(workspaceId=ws["Id"]), *_WORKSPACE_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
