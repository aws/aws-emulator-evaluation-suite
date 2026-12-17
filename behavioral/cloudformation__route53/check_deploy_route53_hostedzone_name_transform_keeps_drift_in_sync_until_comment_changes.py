"""deploy-route53-hostedzone-name-transform-keeps-drift-in-sync-until-comment-changes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-hostedzone-name-transform-keeps-drift-in-sync-until-comment-changes"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

def _resource_drifts(cf, stack_id: str) -> list:
    """Every DescribeStackResourceDrifts row of the stack, following NextToken."""
    rows, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cf.describe_stack_resource_drifts(**kw)
        rows.extend(page["StackResourceDrifts"])
        token = page.get("NextToken")
        if not token:
            return rows


_DRIFT_BUDGET_S = 240.0


def _template(zone_name: str, comment: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {
            "Name": zone_name,
            "HostedZoneConfig": {"Comment": comment},
        }}},
        "Outputs": {"ZoneRef": {"Value": {"Ref": "Zone"}}},
    })


def _detect(cf, stack_id: str) -> tuple[str, dict]:
    """Run DetectStackDrift and poll its status until detection ends; return (id, status)."""
    detection_id = cf.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
    deadline = time.monotonic() + _DRIFT_BUDGET_S
    while True:
        status = cf.describe_stack_drift_detection_status(StackDriftDetectionId=detection_id)
        if status["DetectionStatus"] != "DETECTION_IN_PROGRESS":
            return detection_id, status
        if time.monotonic() > deadline:
            raise AssertionError(f"drift detection still running after {_DRIFT_BUDGET_S:.0f}s")
        time.sleep(2)


def _zone_drift(cf, stack_id: str) -> dict:
    rows = _resource_drifts(cf, stack_id)
    zone_rows = [r for r in rows if r["LogicalResourceId"] == "Zone"]
    assert len(zone_rows) == 1, f"expected one drift row for Zone, got {rows!r}"
    return zone_rows[0]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A hosted zone declared with a mixed-case name and no trailing dot reads back lowercased and
    dotted yet detects IN_SYNC through the Name transform; an out-of-band comment edit is MODIFIED.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/userguide/resource-type-model-false-drift.html
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-r53drift-")
    label = ctx.unique_name("Sim2Real-Drift-")
    declared = f"{label}.Drift.TEST"

    stack_id = create_stack(ctx, cf, stack, _template(declared, "declared comment"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    zone_id = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Zone"
    )["StackResourceDetail"]["PhysicalResourceId"]
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert zone["Name"] == declared.lower() + ".", (
        f"Route 53 reads the zone as {zone['Name']!r}, expected {declared.lower() + '.'!r}"
    )
    assert zone["Config"].get("Comment") == "declared comment", f"zone config {zone['Config']!r}"

    first_id, first = _detect(cf, stack_id)
    got = (first["DetectionStatus"], first.get("StackDriftStatus"),
           first.get("DriftedStackResourceCount"))
    assert got == ("DETECTION_COMPLETE", "IN_SYNC", 0), f"first detection ended {got!r}"
    row = _zone_drift(cf, stack_id)
    assert (row["StackResourceDriftStatus"], row.get("PropertyDifferences", [])) == (
        "IN_SYNC", []), f"zone drift row {row!r}"
    assert row["PhysicalResourceId"] == zone_id, (
        f"drift row names physical id {row['PhysicalResourceId']!r}, the zone is {zone_id!r}"
    )

    r53.update_hosted_zone_comment(Id=zone_id, Comment="edited outside the stack")
    second_id, second = _detect(cf, stack_id)
    assert second_id != first_id, "a second detection reused the first StackDriftDetectionId"
    got = (second["DetectionStatus"], second.get("StackDriftStatus"),
           second.get("DriftedStackResourceCount"))
    assert got == ("DETECTION_COMPLETE", "DRIFTED", 1), f"second detection ended {got!r}"
    row = _zone_drift(cf, stack_id)
    diffs = [(d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"])
             for d in row.get("PropertyDifferences", [])]
    want = [("/HostedZoneConfig/Comment", "declared comment", "edited outside the stack",
             "NOT_EQUAL")]
    assert (row["StackResourceDriftStatus"], diffs) == ("MODIFIED", want), (
        f"zone drift after the edit {row['StackResourceDriftStatus']!r} {diffs!r}"
    )

    delete_stack(cf, stack_id)
    got = _refusal(lambda: r53.get_hosted_zone(Id=zone_id))
    want = ("NoSuchHostedZone", f"No hosted zone found with ID: {zone_id.rsplit('/', 1)[-1]}")
    assert got == want, f"read after the stack delete {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
