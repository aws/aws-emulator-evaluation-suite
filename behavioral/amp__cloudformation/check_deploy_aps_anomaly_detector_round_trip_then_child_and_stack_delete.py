"""deploy-aps-anomaly-detector-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-aps-anomaly-detector-round-trip-then-child-and-stack-delete"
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

_DETECTOR_GONE = ("ResourceNotFoundException", "Anomaly detector not found.")
_WORKSPACE_GONE = ("ResourceNotFoundException", "Workspace not found")
_QUERY = "max(rate(sim2real_checkout_latency_seconds_sum[5m]))"


def _template(ws_alias, detector_alias, with_detector=True):
    resources = {"Prom": {"Type": "AWS::APS::Workspace", "Properties": {"Alias": ws_alias}}}
    outputs = {"WorkspaceId": {"Value": {"Fn::GetAtt": ["Prom", "WorkspaceId"]}}}
    if with_detector:
        resources["Detector"] = {"Type": "AWS::APS::AnomalyDetector", "Properties": {
            "Workspace": {"Fn::GetAtt": ["Prom", "Arn"]},
            "Alias": detector_alias,
            "EvaluationIntervalInSeconds": 300,
            "Configuration": {"RandomCutForest": {
                "Query": _QUERY,
                "ShingleSize": 12,
                "SampleSize": 512,
                "IgnoreNearExpectedFromAbove": {"Amount": 2.5},
                "IgnoreNearExpectedFromBelow": {"Ratio": 0.25},
            }},
            "MissingDataAction": {"Skip": True},
            "Labels": [{"Key": "tier", "Value": "checkout"}],
            "Tags": [{"Key": "sim2real-detector", "Value": detector_alias}],
        }}
        outputs["DetectorRef"] = {"Value": {"Ref": "Detector"}}
        outputs["DetectorArn"] = {"Value": {"Fn::GetAtt": ["Detector", "Arn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _arns_with_alias(amp, ws_id, alias):
    """Detector ARNs ListAnomalyDetectors returns for ``alias`` in the workspace, every page."""
    return sorted(d["arn"] for d in paginate(amp, "list_anomaly_detectors", "anomalyDetectors",
                                             workspaceId=ws_id, alias=alias)
                  if d.get("alias") == alias)


_WS_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_AD_ID = re.compile(r"ad-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation APS anomaly detector reads back through amp with every templated property.

    An update dropping it removes it from the still-live workspace; deleting the stack removes both.
    """
    cf = ctx.client("cloudformation")
    amp = ctx.client("amp")
    stack = ctx.unique_name("sim2real-cfnaps-ad-")
    ws_alias = ctx.unique_name("sim2real-cfnaps-adws-")
    alias = ctx.unique_name("sim2real-cfnaps-ad-")

    stack_id = create_stack(ctx, cf, stack, _template(ws_alias, alias))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    ws_id = out["WorkspaceId"]
    detector_id = out["DetectorArn"].rsplit("/", 1)[-1]
    assert (bool(_WS_ID.fullmatch(ws_id)), bool(_AD_ID.fullmatch(detector_id))) == (True, True), (
        f"GetAtt WorkspaceId ({len(ws_id)} chars) or the DetectorArn's last segment "
        f"({len(detector_id)} chars) is not ws-<uuid> / ad-<uuid>"
    )
    arn = f"arn:{partition}:aps:{ctx.region}:{ctx.account}:anomalydetector/{ws_id}/{detector_id}"

    listed = until(lambda: _arns_with_alias(amp, ws_id, alias), bool)
    assert (listed, out["DetectorRef"], out["DetectorArn"]) == ([arn], arn, arn), (
        f"ListAnomalyDetectors(alias) {listed!r}, Ref {out['DetectorRef']!r}, "
        f"GetAtt Arn {out['DetectorArn']!r}, expected {arn!r}"
    )
    got = until(lambda: amp.describe_anomaly_detector(
        workspaceId=ws_id, anomalyDetectorId=detector_id)["anomalyDetector"],
        lambda d: d["status"]["statusCode"] == "ACTIVE")
    read = {k: got.get(k) for k in ("arn", "anomalyDetectorId", "alias",
                                     "evaluationIntervalInSeconds", "missingDataAction",
                                     "configuration", "labels", "tags")}
    want = {
        "arn": arn, "anomalyDetectorId": detector_id, "alias": alias,
        "evaluationIntervalInSeconds": 300, "missingDataAction": {"skip": True},
        "configuration": {"randomCutForest": {
            "query": _QUERY, "shingleSize": 12, "sampleSize": 512,
            "ignoreNearExpectedFromAbove": {"amount": 2.5},
            "ignoreNearExpectedFromBelow": {"ratio": 0.25},
        }},
        "labels": {"tier": "checkout"},
        "tags": {"sim2real": stack, "sim2real-detector": alias,
                 "aws:cloudformation:stack-name": stack,
                 "aws:cloudformation:logical-id": "Detector",
                 "aws:cloudformation:stack-id": stack_id},
    }
    assert read == want, f"DescribeAnomalyDetector {read!r}, expected {want!r}"

    # Child before parent: dropping only the detector leaves the workspace answering.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(ws_alias, alias, with_detector=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"detector-removing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: amp.describe_anomaly_detector(
        workspaceId=ws_id, anomalyDetectorId=detector_id), timeout_s=180.0)
    expect_error(lambda: amp.describe_anomaly_detector(
        workspaceId=ws_id, anomalyDetectorId=detector_id), *_DETECTOR_GONE)
    parent = amp.describe_workspace(workspaceId=ws_id)["workspace"]
    assert (parent.get("alias"), parent["status"]["statusCode"]) == (ws_alias, "ACTIVE"), (
        f"after dropping the detector the workspace reads {parent!r}"
    )
    remaining = until(lambda: _arns_with_alias(amp, ws_id, alias), lambda r: r == [])
    assert remaining == [], f"ListAnomalyDetectors still lists the dropped detector: {remaining!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: amp.describe_workspace(workspaceId=ws_id), timeout_s=300.0)
    expect_error(lambda: amp.describe_workspace(workspaceId=ws_id), *_WORKSPACE_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
