"""deploy-fsx-openzfs-snapshot-of-absent-volume-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-openzfs-snapshot-of-absent-volume-rejected"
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


# ---- Check-specific: the template, then run(). ----

_ZFS_READY_S = 1800.0  # an OpenZFS file system takes most of this to reach AVAILABLE
_ROLLBACK_S = 900.0
# Well-formed (fsvol- and 17 hex digits) but names no volume in any account.
_ABSENT_VOLUME = "fsvol-00000000000000000"
_REFUSED = (
    "Unable to create a snapshot because the volume was not found "
    "(Service: FSx, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _stack_body(owner, snapshots):
    """A VPC subnet, a retained 64 GiB OpenZFS file system and one AWS::FSx::Snapshot per pair."""
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.74.0.0/16"}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"},
            "CidrBlock": "10.74.8.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "Fs": {"Type": "AWS::FSx::FileSystem", "Properties": {
            "FileSystemType": "OPENZFS",
            "StorageCapacity": 64,
            "SubnetIds": [{"Ref": "Subnet"}],
            "OpenZFSConfiguration": {"DeploymentType": "SINGLE_AZ_1", "ThroughputCapacity": 64,
                                     "AutomaticBackupRetentionDays": 0},
        }, "DeletionPolicy": "RetainExceptOnCreate"},
    }
    for logical, volume in snapshots:
        resources[logical] = {"Type": "AWS::FSx::Snapshot", "Properties": {
            "VolumeId": volume,
            "Name": f"{owner}-{logical.lower()}",
            "Tags": [{"Key": "sim2real-owner", "Value": owner}],
        }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"Root": {"Value": {"Fn::GetAtt": ["Fs", "RootVolumeId"]}},
                    "FileSystem": {"Value": {"Ref": "Fs"}},
                    "Control": {"Value": {"Ref": "Control"}}},
    })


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


def _volume_snapshots(fsx, volume_id):
    return [(s["SnapshotId"], s["Name"]) for s in paginate(
        fsx, "describe_snapshots", "Snapshots",
        Filters=[{"Name": "volume-id", "Values": [volume_id]}])]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::FSx::Snapshot naming a volume that does not exist is refused and rolled back.

    FSx refuses the create as an invalid request and no snapshot appears, while the twin snapshot of the
    file system's real root volume, the same resource with only VolumeId valid, deploys.
    """
    cf = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    owner = ctx.unique_name("sim2real-cfnzfsbad-")
    root = {"Fn::GetAtt": ["Fs", "RootVolumeId"]}

    stack_id = create_stack(ctx, cf, owner, _stack_body(owner, [("Control", root)]))
    status = wait_stack(cf, stack_id, timeout_s=_ZFS_READY_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ctx.on_cleanup(lambda fs=out["FileSystem"]: _drop_file_system(fsx, fs))
    for key, prefix in (("FileSystem", "fs"), ("Root", "fsvol"), ("Control", "fsvolsnap")):
        assert re.fullmatch(prefix + r"-[0-9a-f]{17}", out[key]), (
            f"output {key} {out[key]!r} is not {prefix}- and 17 hex digits"
        )
    control = [(out["Control"], f"{owner}-control")]
    seen = until(lambda: _volume_snapshots(fsx, out["Root"]), bool)
    assert seen == control, f"root volume snapshots {seen!r}, expected the control {control!r}"

    # Break exactly one thing: a second snapshot whose VolumeId names no volume.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(
        owner, [("Control", root), ("Stray", _ABSENT_VOLUME)]))
    status = wait_stack(cf, stack_id, timeout_s=_ROLLBACK_S)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update adding the stray snapshot ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by FSx: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Stray")
    got = handler_reason(reason, ctx.account, owner)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # Nothing was made for the absent volume, and the control snapshot is untouched.
    stray = _volume_snapshots(fsx, _ABSENT_VOLUME)
    assert stray == [], f"snapshots listed for the absent volume: {stray!r}"
    after = _volume_snapshots(fsx, out["Root"])
    assert after == control, f"after the rollback the root volume lists {after!r}"
    lifecycle = fsx.describe_snapshots(SnapshotIds=[out["Control"]])["Snapshots"][0]["Lifecycle"]
    assert lifecycle == "AVAILABLE", f"control snapshot lifecycle {lifecycle!r}"

    _drop_file_system(fsx, out["FileSystem"])
    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
