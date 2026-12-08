"""deploy-fsx-backup-round-trip-tag-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-backup-round-trip-tag-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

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

_NET = "10.87.0.0/16"
_SUBNET = "10.87.12.0/24"
_CAPACITY_GIB = 1200
_THROUGHPUT = 125
# Provisioning a persistent Lustre file system dominates the run; stack waits get this long.
_LUSTRE_WAIT_S = 1500.0


def _template(run: str, az: str, backup_label=None) -> str:
    """A persistent Lustre file system in its own VPC, plus a Backup when ``backup_label`` is set."""
    mark = [{"Key": "sim2real-fsxbak", "Value": run}]
    res = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _NET, "Tags": mark}},
        "Zone": {
            "Type": "AWS::EC2::Subnet",
            "Properties": {"VpcId": {"Ref": "Net"}, "CidrBlock": _SUBNET,
                           "AvailabilityZone": az, "Tags": mark},
        },
        "Guard": {
            "Type": "AWS::EC2::SecurityGroup",
            "Properties": {"GroupDescription": "sim2real lustre servers talk to each other",
                           "VpcId": {"Ref": "Net"}, "Tags": mark},
        },
        "GuardSelf": {
            "Type": "AWS::EC2::SecurityGroupIngress",
            "Properties": {"GroupId": {"Ref": "Guard"}, "IpProtocol": "tcp",
                           "FromPort": 988, "ToPort": 988,
                           "SourceSecurityGroupId": {"Ref": "Guard"}},
        },
        "Lustre": {
            "Type": "AWS::FSx::FileSystem",
            "DependsOn": "GuardSelf",
            "Properties": {
                "FileSystemType": "LUSTRE",
                "StorageCapacity": _CAPACITY_GIB,
                "SubnetIds": [{"Ref": "Zone"}],
                "SecurityGroupIds": [{"Ref": "Guard"}],
                "LustreConfiguration": {
                    "DeploymentType": "PERSISTENT_2",
                    "PerUnitStorageThroughput": _THROUGHPUT,
                    "AutomaticBackupRetentionDays": 0,
                    "CopyTagsToBackups": False,
                },
                "Tags": mark,
            },
        },
    }
    out = {"LustreId": {"Value": {"Ref": "Lustre"}}}
    if backup_label is not None:
        res["Snap"] = {
            "Type": "AWS::FSx::Backup",
            "Properties": {"FileSystemId": {"Ref": "Lustre"},
                           "Tags": [{"Key": "sim2real-fsxbak-label", "Value": backup_label}]},
        }
        out["SnapRef"] = {"Value": {"Ref": "Snap"}}
        out["SnapId"] = {"Value": {"Fn::GetAtt": ["Snap", "BackupId"]}}
        out["SnapArn"] = {"Value": {"Fn::GetAtt": ["Snap", "ResourceARN"]}}
        out["SnapType"] = {"Value": {"Fn::GetAtt": ["Snap", "Type"]}}
        out["SnapLifecycle"] = {"Value": {"Fn::GetAtt": ["Snap", "Lifecycle"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": out})


def _first_zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available zone"
    return zones[0]


def _backups_of(fsx, fs_id: str) -> list[dict]:
    """Every backup FSx lists for ``fs_id``, read page by page."""
    return paginate(fsx, "describe_backups", "Backups",
                    Filters=[{"Name": "file-system-id", "Values": [fs_id]}])


def _template_tags(tag_list) -> dict:
    """Tags minus the propagated stack tag and AWS-reserved keys."""
    return {t["Key"]: t["Value"] for t in tag_list
            if t["Key"] != "sim2real" and not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation AWS::FSx::Backup of a Lustre file system is a real FSx backup.

    FSx lists it with the template's tags, Ref and GetAtt; a tag update keeps the same backup,
    dropping it deletes it while the file system stays, and the stack delete removes both.
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    cfn = ctx.client("cloudformation")
    run_name = ctx.unique_name("sim2real-fsxbak-")
    az = _first_zone(ec2)

    stack_id = create_stack(ctx, cfn, run_name, _template(run_name, az, "first"))
    status = wait_stack(cfn, stack_id, timeout_s=_LUSTRE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    fs_id = out["LustreId"]
    partition = stack_id.split(":")[1]

    # Independent read: every backup FSx lists for the stack's file system.
    listed = until(lambda: _backups_of(fsx, fs_id), bool)
    assert [b["BackupId"] for b in listed] == [out["SnapId"]], (
        f"FSx lists backups {[b['BackupId'] for b in listed]!r}; GetAtt BackupId is "
        f"{out['SnapId']!r}"
    )
    backup = listed[0]
    backup_id = backup["BackupId"]
    arn = f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:backup/{backup_id}"
    assert (out["SnapRef"], out["SnapArn"], backup["ResourceARN"]) == (arn, arn, arn), (
        f"Ref {out['SnapRef']!r}, GetAtt ResourceARN {out['SnapArn']!r} and FSx ARN "
        f"{backup['ResourceARN']!r} should all be {arn!r}"
    )
    got = (backup["Type"], backup["Lifecycle"], backup["FileSystem"]["FileSystemId"],
           backup["FileSystem"]["FileSystemType"], backup["FileSystem"]["StorageCapacity"],
           out["SnapType"], out["SnapLifecycle"], _template_tags(backup.get("Tags", [])))
    want = ("USER_INITIATED", "AVAILABLE", fs_id, "LUSTRE", _CAPACITY_GIB,
            "USER_INITIATED", "AVAILABLE", {"sim2real-fsxbak-label": "first"})
    assert got == want, f"backup reads {got!r}, expected {want!r}"

    # In-place tag update: the same backup (id, CreationTime) carries the new tag value.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(run_name, az, "second"))
    status = wait_stack(cfn, stack_id, timeout_s=_LUSTRE_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"tag-changing update ended {status!r}"
    relabelled = until(
        lambda: _template_tags(paginate(fsx, "list_tags_for_resource", "Tags", ResourceARN=arn)),
        lambda t: t != {"sim2real-fsxbak-label": "first"},
    )
    assert relabelled == {"sim2real-fsxbak-label": "second"}, f"backup tags {relabelled!r}"
    same = fsx.describe_backups(BackupIds=[backup_id])["Backups"]
    assert [(b["BackupId"], b["CreationTime"]) for b in same] == [
        (backup_id, backup["CreationTime"])
    ], f"after the tag update FSx reads {same!r}"

    # Child before parent: dropping the Backup deletes it while the file system answers.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(run_name, az))
    status = wait_stack(cfn, stack_id, timeout_s=_LUSTRE_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"backup-removing update ended {status!r}"
    until_raises(lambda: fsx.describe_backups(BackupIds=[backup_id]), timeout_s=300.0)
    backup_gone = ("BackupNotFound", f"Backup '{backup_id}' does not exist.")
    expect_error(lambda: fsx.describe_backups(BackupIds=[backup_id]), *backup_gone)
    remaining = until(lambda: _backups_of(fsx, fs_id), lambda r: r == [], timeout_s=300.0)
    assert remaining == [], f"FSx still lists backups for the file system: {remaining!r}"
    lustre = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"]
    assert [(f["FileSystemId"], f["Lifecycle"]) for f in lustre] == [(fs_id, "AVAILABLE")], (
        f"after dropping the backup the file system reads {lustre!r}"
    )

    # A Backup still in the stack at its delete goes with it, and so does the file system.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(run_name, az, "third"))
    status = wait_stack(cfn, stack_id, timeout_s=_LUSTRE_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"backup-adding update ended {status!r}"
    last_id = stack_outputs(cfn, stack_id)["SnapId"]
    readded = until(lambda: _backups_of(fsx, fs_id), bool)
    assert [b["BackupId"] for b in readded] == [last_id], (
        f"FSx lists backups {[b['BackupId'] for b in readded]!r}; GetAtt BackupId is {last_id!r}"
    )
    assert last_id != backup_id, "the re-added Backup reuses the deleted backup's id"

    delete_stack(cfn, stack_id)
    until_raises(lambda: fsx.describe_backups(BackupIds=[last_id]), timeout_s=300.0)
    last_gone = ("BackupNotFound", f"Backup '{last_id}' does not exist.")
    expect_error(lambda: fsx.describe_backups(BackupIds=[last_id]), *last_gone)
    until_raises(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]), timeout_s=300.0)
    fs_gone = ("FileSystemNotFound", f"File system '{fs_id}' does not exist.")
    expect_error(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]), *fs_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
