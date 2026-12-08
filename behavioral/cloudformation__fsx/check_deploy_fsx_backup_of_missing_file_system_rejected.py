"""deploy-fsx-backup-of-missing-file-system-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-backup-of-missing-file-system-rejected"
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

_NET = "10.91.0.0/16"
_SUBNET = "10.91.40.0/24"
# A well-formed file system id no account holds: the handler must look it up and refuse.
_ABSENT_FS = "fs-" + "0" * 17
# Provisioning a persistent Lustre file system dominates the run; stack waits get this long.
_LUSTRE_WAIT_S = 1500.0
_REFUSED = (
    f"File system '{_ABSENT_FS}' does not exist. "
    'Response body: {"__type":"FileSystemNotFound"} (Service: FSx; Operation: CreateBackup; '
    "Status Code: 400; Error Code: FileSystemNotFound; Request ID: <id>)",
    "InvalidRequest",
)


def _control_template(run: str, az: str) -> str:
    """A persistent Lustre file system with a Backup whose FileSystemId is the file system's Ref."""
    mark = [{"Key": "sim2real-fsxbakneg", "Value": run}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _NET, "Tags": mark}},
            "Zone": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": _SUBNET, "AvailabilityZone": az,
                "Tags": mark}},
            "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real lustre peers", "VpcId": {"Ref": "Net"},
                "Tags": mark}},
            "GuardSelf": {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
                "GroupId": {"Ref": "Guard"}, "IpProtocol": "tcp", "FromPort": 988,
                "ToPort": 988, "SourceSecurityGroupId": {"Ref": "Guard"}}},
            "Lustre": {"Type": "AWS::FSx::FileSystem", "DependsOn": "GuardSelf", "Properties": {
                "FileSystemType": "LUSTRE", "StorageCapacity": 1200,
                "SubnetIds": [{"Ref": "Zone"}], "SecurityGroupIds": [{"Ref": "Guard"}],
                "LustreConfiguration": {"DeploymentType": "PERSISTENT_2",
                                        "PerUnitStorageThroughput": 125,
                                        "AutomaticBackupRetentionDays": 0,
                                        "CopyTagsToBackups": False},
                "Tags": mark}},
            "Snap": {"Type": "AWS::FSx::Backup", "Properties": {
                "FileSystemId": {"Ref": "Lustre"}, "Tags": mark}},
        },
        "Outputs": {"LustreId": {"Value": {"Ref": "Lustre"}},
                    "SnapId": {"Value": {"Fn::GetAtt": ["Snap", "BackupId"]}}},
    })


def _refused_template(run: str) -> str:
    """The same Backup, its FileSystemId a literal id that names no file system."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Snap": {"Type": "AWS::FSx::Backup", "Properties": {
            "FileSystemId": _ABSENT_FS,
            "Tags": [{"Key": "sim2real-fsxbakneg", "Value": run}]}}},
    })


def _first_zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available zone"
    return zones[0]


def _marked_backups(fsx, key: str, value: str) -> list[str]:
    """Ids of every backup in the account, all pages, whose tag ``key`` equals ``value``."""
    return [b["BackupId"] for b in paginate(fsx, "describe_backups", "Backups")
            if {t["Key"]: t["Value"] for t in b.get("Tags", [])}.get(key) == value]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation AWS::FSx::Backup naming a file system that does not exist fails.

    The FSx handler refuses it as not found and no backup is made, while the same Backup naming
    a real Lustre file system deploys and FSx lists it.
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    cfn = ctx.client("cloudformation")
    good = ctx.unique_name("sim2real-fsxbakneg-ok-")
    bad = ctx.unique_name("sim2real-fsxbakneg-no-")
    az = _first_zone(ec2)

    # Twin control first: the Backup deploys when its FileSystemId names a real file system.
    good_id = create_stack(ctx, cfn, good, _control_template(good, az))
    bad_id = create_stack(ctx, cfn, bad, _refused_template(bad))

    status = wait_stack(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"refused stack ended {status!r}"
    rows = validation_rows(cfn, bad_id)
    assert rows == [], f"refused by early validation, not by the FSx handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cfn, bad_id), "Snap"), ctx.account)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    status = wait_stack(cfn, good_id, timeout_s=_LUSTRE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cfn, good_id))!r}"
    )
    out = stack_outputs(cfn, good_id)
    listed = until(lambda: _marked_backups(fsx, "sim2real-fsxbakneg", good), bool)
    assert listed == [out["SnapId"]], f"FSx lists {listed!r} for the control's Backup"

    # The refused Backup left nothing behind: no backup carries its tag.
    assert _marked_backups(fsx, "sim2real-fsxbakneg", bad) == [], "the refused Backup exists"
    absent = ("FileSystemNotFound", f"File system '{_ABSENT_FS}' does not exist.")
    expect_error(lambda: fsx.describe_file_systems(FileSystemIds=[_ABSENT_FS]), *absent)

    delete_stack(cfn, good_id)
    until_raises(lambda: fsx.describe_backups(BackupIds=[out["SnapId"]]), timeout_s=300.0)
    backup_gone = ("BackupNotFound", f"Backup '{out['SnapId']}' does not exist.")
    expect_error(lambda: fsx.describe_backups(BackupIds=[out["SnapId"]]), *backup_gone)
    until_raises(lambda: fsx.describe_file_systems(FileSystemIds=[out["LustreId"]]),
                 timeout_s=300.0)
    fs_gone = ("FileSystemNotFound", f"File system '{out['LustreId']}' does not exist.")
    expect_error(lambda: fsx.describe_file_systems(FileSystemIds=[out["LustreId"]]), *fs_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
