"""deploy-lightsail-disk-snapshot-round-trip-child-removal-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-disk-snapshot-round-trip-child-removal-and-stack-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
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

_DISK_GB = 8


def _first_zone(lightsail, region):
    """An Availability Zone Lightsail reports as available in ``region``, lowest name first."""
    listing = lightsail.get_regions(includeAvailabilityZones=True)["regions"]
    names = sorted(
        az["zoneName"] for r in listing if r["name"] == region
        for az in r.get("availabilityZones", []) if az.get("state") == "available"
    )
    assert names, f"no available Lightsail zone in {region!r}: {listing!r}"
    return names[0]


def _stack_body(disk_name, zone, snap_name, note, with_snapshot=True):
    resources = {"SourceDisk": {"Type": "AWS::Lightsail::Disk", "Properties": {
        "DiskName": disk_name, "SizeInGb": _DISK_GB, "AvailabilityZone": zone,
    }}}
    outputs = {"DiskOut": {"Value": {"Ref": "SourceDisk"}}}
    if with_snapshot:
        resources["Snap"] = {"Type": "AWS::Lightsail::DiskSnapshot", "Properties": {
            "DiskSnapshotName": snap_name,
            "DiskName": {"Ref": "SourceDisk"},
            "Tags": [{"Key": "sim2real-snap-note", "Value": note}],
        }}
        outputs.update({
            "SnapRef": {"Value": {"Ref": "Snap"}},
            "SnapArn": {"Value": {"Fn::GetAtt": ["Snap", "DiskSnapshotArn"]}},
            "SnapFrom": {"Value": {"Fn::GetAtt": ["Snap", "FromDiskName"]}},
            "SnapKind": {"Value": {"Fn::GetAtt": ["Snap", "ResourceType"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _snapshots_called(lightsail, snap_name):
    return [s for s in paginate(lightsail, "get_disk_snapshots", "diskSnapshots")
            if s["name"] == snap_name]


def _tags_of(item):
    return {t["key"]: t.get("value", "") for t in item.get("tags", [])}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lightsail disk snapshot reads back through Lightsail from its source disk.

    A tag update keeps the same snapshot; an update dropping it removes it while the disk remains,
    and the stack delete removes the disk.
    """
    cf = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    stack = ctx.unique_name("sim2real-cfnls-snap-")
    disk_name = ctx.unique_name("sim2real-cfnls-snapsrc-")
    snap_name = ctx.unique_name("sim2real-cfnls-snapshot-")
    zone = _first_zone(lightsail, ctx.region)

    stack_id = create_stack(ctx, cf, stack, _stack_body(disk_name, zone, snap_name, "alpha"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against the paginated GetDiskSnapshots listing, not only a read keyed by the Ref.
    found = until(lambda: _snapshots_called(lightsail, snap_name), bool)
    assert [s["name"] for s in found] == [out["SnapRef"]], (
        f"GetDiskSnapshots lists {[s['name'] for s in found]!r}; Ref is {out['SnapRef']!r}"
    )
    disk = lightsail.get_disk(diskName=disk_name)["disk"]
    snap = until(lambda: lightsail.get_disk_snapshot(diskSnapshotName=snap_name)["diskSnapshot"],
                 lambda s: s["state"] == "completed", timeout_s=300.0)
    want_prefix = f"arn:{partition}:lightsail:{ctx.region}:{ctx.account}:DiskSnapshot/"
    assert snap["arn"].startswith(want_prefix) and snap["arn"] == out["SnapArn"], (
        f"GetAtt DiskSnapshotArn {out['SnapArn']!r}, GetDiskSnapshot arn {snap['arn']!r}, "
        f"expected prefix {want_prefix!r}"
    )
    assert (out["SnapFrom"], out["SnapKind"]) == (disk_name, "DiskSnapshot"), (
        f"GetAtt FromDiskName/ResourceType read {(out['SnapFrom'], out['SnapKind'])!r}"
    )
    seen = (snap["fromDiskName"], snap["fromDiskArn"], snap["sizeInGb"], snap["resourceType"],
            snap["location"]["regionName"], snap["isFromAutoSnapshot"])
    want = (disk_name, disk["arn"], _DISK_GB, "DiskSnapshot", ctx.region, False)
    assert seen == want, f"GetDiskSnapshot reads {seen!r}, expected {want!r}"
    want_tags = {"sim2real": stack, "sim2real-snap-note": "alpha"}
    assert _tags_of(snap) == want_tags, f"snapshot tags {_tags_of(snap)!r}, want {want_tags!r}"

    # Tags update in place: the same snapshot ARN and creation time carry the new value.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_stack_body(disk_name, zone, snap_name, "beta"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    want_tags = {"sim2real": stack, "sim2real-snap-note": "beta"}
    later = until(lambda: lightsail.get_disk_snapshot(diskSnapshotName=snap_name)["diskSnapshot"],
                  lambda s: _tags_of(s) == want_tags)
    assert (later["arn"], later["createdAt"]) == (snap["arn"], snap["createdAt"]), (
        f"the tag update replaced the snapshot: createdAt {later['createdAt']!r} "
        f"vs {snap['createdAt']!r}"
    )

    # Dropping only the snapshot deletes it while its source disk still answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_stack_body(disk_name, zone, snap_name, "beta", False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"snapshot-removing update ended {status!r}"
    until_raises(lambda: lightsail.get_disk_snapshot(diskSnapshotName=snap_name))
    snap_gone = ("NotFoundException", "The DiskSnapshot does not exist: <name>")
    expect_error(lambda: lightsail.get_disk_snapshot(diskSnapshotName=snap_name), *snap_gone,
                 names=(snap_name,))
    left = until(lambda: _snapshots_called(lightsail, snap_name), lambda r: r == [])
    assert left == [], f"GetDiskSnapshots still lists the removed snapshot: {left!r}"
    still = lightsail.get_disk(diskName=disk_name)["disk"]
    assert (still["arn"], still["state"]) == (disk["arn"], "available"), (
        f"source disk after the snapshot removal reads {(still['arn'], still['state'])!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: lightsail.get_disk(diskName=disk_name))
    disk_gone = ("NotFoundException", "The Disk does not exist: <name>")
    expect_error(lambda: lightsail.get_disk(diskName=disk_name), *disk_gone, names=(disk_name,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
