"""deploy-lightsail-disk-snapshot-of-missing-disk-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-disk-snapshot-of-missing-disk-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

# CloudFormation helpers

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
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails, not []."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId after any create or update; unless DELETE_COMPLETE, raise each reason."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted needs no delete."""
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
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


def expect_error(fn, code, message, names=(), undo=None):
    """Assert ``fn()`` raises ``(code, message)``, each of ``names`` in the message read as <name>.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(name, "<name>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# The templates and the check

def _first_zone(lightsail, region):
    """An Availability Zone Lightsail reports as available in ``region``, lowest name first."""
    listing = lightsail.get_regions(includeAvailabilityZones=True)["regions"]
    names = sorted(
        az["zoneName"] for r in listing if r["name"] == region
        for az in r.get("availabilityZones", []) if az.get("state") == "available"
    )
    assert names, f"no available Lightsail zone in {region!r}: {listing!r}"
    return names[0]


def _disk_only(disk_name, zone):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Vol": {"Type": "AWS::Lightsail::Disk", "Properties": {
            "DiskName": disk_name, "SizeInGb": 8, "AvailabilityZone": zone}},
    }})


def _snapshot_of(source_disk, snap_name):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Shot": {"Type": "AWS::Lightsail::DiskSnapshot", "Properties": {
            "DiskSnapshotName": snap_name, "DiskName": source_disk}},
    }})


def _snapshot_names(lightsail, snap_name):
    return [s["name"] for s in paginate(lightsail, "get_disk_snapshots", "diskSnapshots")
            if s["name"] == snap_name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lightsail disk snapshot naming a disk that does not exist fails and rolls back.

    The handler's refusal names the missing disk and no snapshot exists, while the same template
    naming an existing disk deploys a completed snapshot.
    """
    cf = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    real_disk = ctx.unique_name("sim2real-cfnls-negsrc-")
    absent_disk = ctx.unique_name("sim2real-cfnls-nodisk-")
    good_snap = ctx.unique_name("sim2real-cfnls-goodshot-")
    bad_snap = ctx.unique_name("sim2real-cfnls-badshot-")
    zone = _first_zone(lightsail, ctx.region)

    disk_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnls-negdisk-"),
                              _disk_only(real_disk, zone))
    status = wait_stack(cf, disk_stack, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"disk stack ended {status!r}"

    # Control: the identical snapshot template naming the disk that exists.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnls-goodsnap-"),
                           _snapshot_of(real_disk, good_snap))
    status = wait_stack(cf, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    shot = until(lambda: lightsail.get_disk_snapshot(diskSnapshotName=good_snap)["diskSnapshot"],
                 lambda s: s["state"] == "completed", timeout_s=300.0)
    assert shot["fromDiskName"] == real_disk, f"control snapshot source {shot['fromDiskName']!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnls-badsnap-"),
                          _snapshot_of(absent_disk, bad_snap))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"stack naming a missing disk ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation rather than by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Shot")
    got = handler_reason(reason, ctx.account, absent_disk)
    want = ("The Disk does not exist: <name> (Service: Lightsail, Status Code: 400, "
            "Request ID: <id>) (SDK Attempt Count: <n>)", "NotFound")
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # The refused create left nothing behind under the snapshot's name.
    assert _snapshot_names(lightsail, bad_snap) == [], "the refused snapshot is listed"
    never = ("NotFoundException", "The DiskSnapshot does not exist: <name>")
    expect_error(lambda: lightsail.get_disk_snapshot(diskSnapshotName=bad_snap), *never,
                 names=(bad_snap,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
