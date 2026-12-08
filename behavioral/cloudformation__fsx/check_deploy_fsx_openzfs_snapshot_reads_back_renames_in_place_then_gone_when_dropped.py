"""deploy-fsx-openzfs-snapshot-reads-back-renames-in-place-then-gone-when-dropped."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-openzfs-snapshot-reads-back-renames-in-place-then-gone-when-dropped"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

# ---- CloudFormation helpers ----

_DELETE_BUDGET_S = 1500.0  # one stack per check; an OpenZFS file system delete fits the 1800 s budget
_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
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


def expect_error_masked(fn, code, message, masks):
    """Assert ``fn()`` raises exactly ``(code, message)`` once each run-minted id is masked.

    ``masks`` maps an id this run created to its placeholder in ``message``.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        text = err.get("Message") or ""
        for value, placeholder in masks.items():
            text = text.replace(value, placeholder)
        got = (err.get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_FS_CREATE_S = 1800.0  # an OpenZFS file system takes most of this to reach AVAILABLE
_UPDATE_S = 900.0
_SNAPSHOT_GONE = ("SnapshotNotFound", "Unable to describe snapshot because the snapshot is not found")


def _template(stack, snap_name, with_snapshot=True):
    """A one-subnet VPC, a retained minimal OpenZFS file system and, optionally, a root snapshot."""
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.73.0.0/16"}},
        "Sub": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"},
            "CidrBlock": "10.73.4.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "Zfs": {"Type": "AWS::FSx::FileSystem", "Properties": {
            "FileSystemType": "OPENZFS",
            "StorageCapacity": 64,
            "SubnetIds": [{"Ref": "Sub"}],
            "OpenZFSConfiguration": {
                "DeploymentType": "SINGLE_AZ_1",
                "ThroughputCapacity": 64,
                "AutomaticBackupRetentionDays": 0,
            },
            "Tags": [{"Key": "sim2real-zfs", "Value": stack}],
        }, "DeletionPolicy": "RetainExceptOnCreate"},
    }
    outputs = {"RootVolume": {"Value": {"Fn::GetAtt": ["Zfs", "RootVolumeId"]}},
               "FileSystem": {"Value": {"Ref": "Zfs"}}}
    if with_snapshot:
        resources["Snap"] = {"Type": "AWS::FSx::Snapshot", "Properties": {
            "VolumeId": {"Fn::GetAtt": ["Zfs", "RootVolumeId"]},
            "Name": snap_name,
            "Tags": [{"Key": "sim2real-snap", "Value": stack}],
        }}
        outputs["SnapRef"] = {"Value": {"Ref": "Snap"}}
        outputs["SnapArn"] = {"Value": {"Fn::GetAtt": ["Snap", "ResourceARN"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _drop_file_system(fsx, fs_id, budget_s=1200.0):
    """Delete the file system through FSx with no final backup; return once FSx no longer has it.

    CloudFormation keeps a final backup of a deleted OpenZFS file system, so the stack retains it.
    """
    try:
        lifecycle = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]["Lifecycle"]
        if lifecycle != "DELETING":
            fsx.delete_file_system(FileSystemId=fs_id, OpenZFSConfiguration={
                "SkipFinalBackup": True, "Options": ["DELETE_CHILD_VOLUMES_AND_SNAPSHOTS"]})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return
        raise
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        try:
            fsx.describe_file_systems(FileSystemIds=[fs_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"file system {fs_id} still present after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _customer_tags(tag_list):
    """Tags minus the aws: system tags CloudFormation adds."""
    return {t["Key"]: t["Value"] for t in tag_list or [] if not t["Key"].startswith("aws:")}


def _snapshots_on(fsx, volume_id):
    return paginate(fsx, "describe_snapshots", "Snapshots",
                    Filters=[{"Name": "volume-id", "Values": [volume_id]}])


def _snapshot(fsx, snapshot_id):
    found = fsx.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"]
    assert len(found) == 1, f"DescribeSnapshots by id returned {len(found)} snapshots"
    return found[0]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack's AWS::FSx::Snapshot of an OpenZFS root volume is a real FSx snapshot.

    Ref, ResourceARN, name, volume and tags read back through FSx; a rename keeps the same
    snapshot; dropping it from the template deletes it while its volume stays.
    """
    cf = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    stack = ctx.unique_name("sim2real-cfnzfssnap-")
    first_name = ctx.unique_name("sim2real-zfssnap-")
    second_name = ctx.unique_name("sim2real-zfssnap-renamed-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, first_name))
    status = wait_stack(cf, stack_id, timeout_s=_FS_CREATE_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ctx.on_cleanup(lambda fs=out["FileSystem"]: _drop_file_system(fsx, fs))
    for key, prefix in (("FileSystem", "fs"), ("RootVolume", "fsvol"), ("SnapRef", "fsvolsnap")):
        assert re.fullmatch(prefix + r"-[0-9a-f]{17}", out[key]), (
            f"output {key} {out[key]!r} is not {prefix}- and 17 hex digits"
        )
    partition = stack_id.split(":")[1]

    # The root volume the snapshot names is the file system's own, read from FSx.
    volumes = paginate(fsx, "describe_volumes", "Volumes",
                       Filters=[{"Name": "file-system-id", "Values": [out["FileSystem"]]}])
    vol_ids = [v["VolumeId"] for v in volumes]
    assert vol_ids == [out["RootVolume"]], (
        f"file system volumes {vol_ids!r}, GetAtt RootVolumeId {out['RootVolume']!r}"
    )

    # Ref against an independent listing: every snapshot of the root volume.
    listed = until(lambda: _snapshots_on(fsx, out["RootVolume"]), bool)
    assert [s["SnapshotId"] for s in listed] == [out["SnapRef"]], (
        f"snapshots of the root volume {[s['SnapshotId'] for s in listed]!r}, "
        f"Ref {out['SnapRef']!r}"
    )
    snap = _snapshot(fsx, out["SnapRef"])
    want_arn = (f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:snapshot/"
                f"{out['RootVolume']}/{out['SnapRef']}")
    assert (out["SnapArn"], snap["ResourceARN"]) == (want_arn, want_arn), (
        f"GetAtt ResourceARN {out['SnapArn']!r}, FSx ResourceARN {snap['ResourceARN']!r}, "
        f"expected {want_arn!r}"
    )
    got = (snap["Name"], snap["VolumeId"], snap["Lifecycle"])
    assert got == (first_name, out["RootVolume"], "AVAILABLE"), f"snapshot reads {got!r}"
    snap_tags = _customer_tags(fsx.list_tags_for_resource(ResourceARN=snap["ResourceARN"]).get("Tags"))
    assert snap_tags == {"sim2real": stack, "sim2real-snap": stack}, f"snapshot tags {snap_tags!r}"

    # Name updates without interruption: the same snapshot id carries the new name.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, second_name))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_S)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"
    assert stack_outputs(cf, stack_id)["SnapRef"] == out["SnapRef"], "rename replaced the snapshot"
    renamed = until(lambda: _snapshot(fsx, out["SnapRef"]), lambda s: s["Name"] == second_name)
    kept = (renamed["Name"], renamed["VolumeId"], renamed["CreationTime"])
    assert kept == (second_name, out["RootVolume"], snap["CreationTime"]), (
        f"after the rename the snapshot reads {kept!r}"
    )

    # Dropping the resource deletes the snapshot; its volume still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, second_name, False))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_S)
    assert status == "UPDATE_COMPLETE", f"snapshot-removing update ended {status!r}"
    until_raises(lambda: _snapshot(fsx, out["SnapRef"]))
    expect_error(lambda: fsx.describe_snapshots(SnapshotIds=[out["SnapRef"]]), *_SNAPSHOT_GONE)
    remaining = until(lambda: _snapshots_on(fsx, out["RootVolume"]), lambda r: r == [])
    assert remaining == [], f"the root volume still lists snapshots {remaining!r}"
    volume = fsx.describe_volumes(VolumeIds=[out["RootVolume"]])["Volumes"][0]
    assert volume["Lifecycle"] == "AVAILABLE", f"root volume reads {volume['Lifecycle']!r}"

    _drop_file_system(fsx, out["FileSystem"])
    expect_error_masked(lambda: fsx.describe_file_systems(FileSystemIds=[out["FileSystem"]]),
                        "FileSystemNotFound", "File system '<fs>' does not exist.",
                        {out["FileSystem"]: "<fs>"})
    delete_stack(cf, stack_id)
    expect_error(lambda: fsx.describe_snapshots(SnapshotIds=[out["SnapRef"]]), *_SNAPSHOT_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
