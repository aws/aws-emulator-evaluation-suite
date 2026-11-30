"""function-creates-snapshot-and-backup-of-openzfs-file-system."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-creates-snapshot-and-backup-of-openzfs-file-system"
GROUP = "data-protection"
SERVICES = ["fsx", "lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_FSX_ACTIONS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["fsx:CreateSnapshot", "fsx:CreateBackup", "fsx:TagResource"],
                   "Resource": "*"}],
}
_NFS_PORTS = [(111, 111), (2049, 2049), (20001, 20003)]
_SNAPSHOT_ID = re.compile(r"(fs)?volsnap-[0-9a-f]{8,}")
_BACKUP_ID = re.compile(r"backup-[0-9a-f]{8,}")

# The function takes the volume and file system to protect from its event and returns the
# identifiers FSx minted, so the caller can read both back through FSx itself.
_SRC = '''
import boto3

fsx = boto3.client("fsx")


def handler(event, context):
    tag = [{"Key": "sim2real", "Value": event["tag"]}]
    snap = fsx.create_snapshot(Name=event["snapshot_name"], VolumeId=event["volume_id"], Tags=tag)
    backup = fsx.create_backup(FileSystemId=event["file_system_id"], Tags=tag)
    return {"snapshot_id": snap["Snapshot"]["SnapshotId"],
            "backup_id": backup["Backup"]["BackupId"]}
'''


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SRC)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _poll(ctx, read, done, what: str, *, reserve_s: float):
    """Read until ``done(value)``, backing off from 2 s to 30 s, within the check's time left."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 1800.0) - reserve_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} not reached in time; last read {value!r}"
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _gone(read, code: str):
    """A list reader that answers ``[]`` once the resource answers its own not-found ``code``."""

    def wrapped():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return []
            raise

    return wrapped


def _create_function(lam, name: str, role_arn: str) -> None:
    """Create the function, waiting out the new role's propagation with a bounded retry."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=30, MemorySize=128, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new execution role never became assumable by Lambda")


def _delete_security_group(ctx, ec2, group_id: str) -> None:
    """Delete the group once the file system's interface has released it, within the time left."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
            pause = min(2 ** attempt, 30)
            if (ctx.time_left() or 600.0) < pause + 10:
                raise
            time.sleep(pause)
    raise AssertionError(f"security group {group_id!r} still in use after bounded retries")


def _delete_file_system(fsx, fs_id: str) -> None:
    fsx.delete_file_system(FileSystemId=fs_id, OpenZFSConfiguration={
        "SkipFinalBackup": True, "Options": ["DELETE_CHILD_VOLUMES_AND_SNAPSHOTS"]})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda function calling CreateSnapshot and CreateBackup protects the file system it was
    handed: FSx reports the snapshot on the root volume and a user-initiated backup, both AVAILABLE.

    Reference: https://docs.aws.amazon.com/fsx/latest/OpenZFSGuide/snapshots-openzfs.html
    """
    iam, lam, fsx = ctx.client("iam"), ctx.client("lambda"), ctx.client("fsx")
    ec2, logs = ctx.client("ec2"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-zfsprot-")
    snapshot_name = ctx.unique_name("sim2real-xsvc-zfssnap-")

    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-zfs-sg-"), VpcId=net.vpc_id,
        Description="sim2real NFS reachable only from members of this group",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_security_group(ctx, ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[
        {"IpProtocol": proto, "FromPort": lo, "ToPort": hi, "UserIdGroupPairs": [{"GroupId": sg_id}]}
        for proto in ("tcp", "udp") for lo, hi in _NFS_PORTS])

    fs = fsx.create_file_system(
        FileSystemType="OPENZFS", StorageCapacity=64, StorageType="SSD",
        SubnetIds=[net.subnet_ids[0]], SecurityGroupIds=[sg_id],
        OpenZFSConfiguration={"DeploymentType": "SINGLE_AZ_1", "ThroughputCapacity": 64,
                              "AutomaticBackupRetentionDays": 0},
        Tags=[{"Key": "sim2real", "Value": CHECK},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-zfs-")}],
    )["FileSystem"]
    fs_id = fs["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _delete_file_system(fsx, fs_id), "FileSystemNotFound"))

    # The function and its role are built while the file system provisions.
    role = ctx.unique_name("sim2real-xsvc-zfsprot-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="fsx-protect",
                        PolicyDocument=json.dumps(_FSX_ACTIONS))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="fsx-protect"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    fs = _poll(ctx, lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0],
               lambda f: f["Lifecycle"] == "AVAILABLE",
               "file system AVAILABLE", reserve_s=700.0)
    root_volume = fs["OpenZFSConfiguration"]["RootVolumeId"]

    event = {"volume_id": root_volume, "file_system_id": fs_id,
             "snapshot_name": snapshot_name, "tag": CHECK}
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
    out = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the function failed: {out!r}"
    snapshot_id, backup_id = out["snapshot_id"], out["backup_id"]
    ctx.on_cleanup(_teardown(lambda: fsx.delete_backup(BackupId=backup_id), "BackupNotFound"))
    ctx.on_cleanup(_teardown(lambda: fsx.delete_snapshot(SnapshotId=snapshot_id),
                             "SnapshotNotFound"))
    assert _SNAPSHOT_ID.fullmatch(snapshot_id), (
        f"snapshot id of length {len(snapshot_id)} does not have the volsnap- id shape")
    assert _BACKUP_ID.fullmatch(backup_id), (
        f"backup id of length {len(backup_id)} does not have the backup- id shape")

    snap = _poll(ctx, lambda: fsx.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0],
                 lambda s: s["Lifecycle"] == "AVAILABLE",
                 "snapshot AVAILABLE", reserve_s=660.0)
    assert (snap["Lifecycle"], snap["Name"], snap["VolumeId"]) == (
        "AVAILABLE", snapshot_name, root_volume), (
        f"snapshot read back as {snap['Lifecycle']!r}, name match {snap['Name'] == snapshot_name}, "
        f"on the root volume {snap['VolumeId'] == root_volume}")
    listed = [s["SnapshotId"] for s in fsx.describe_snapshots(
        Filters=[{"Name": "volume-id", "Values": [root_volume]}])["Snapshots"]]
    assert listed == [snapshot_id], f"the root volume lists {len(listed)} snapshot(s)"

    backup = _poll(ctx, lambda: fsx.describe_backups(BackupIds=[backup_id])["Backups"][0],
                   lambda b: b["Lifecycle"] == "AVAILABLE",
                   "backup AVAILABLE", reserve_s=620.0)
    assert (backup["Lifecycle"], backup["Type"]) == ("AVAILABLE", "USER_INITIATED"), (
        f"backup ended {backup['Lifecycle']!r} of type {backup['Type']!r}")
    assert backup["FileSystem"]["FileSystemId"] == fs_id, "the backup names another file system"
    assert backup["FileSystem"]["FileSystemType"] == "OPENZFS", (
        f"backup of a {backup['FileSystem']['FileSystemType']!r} file system")

    # The file system and its interface go before the cleanup budget starts.
    fsx.delete_backup(BackupId=backup_id)
    _poll(ctx, _gone(lambda: fsx.describe_backups(BackupIds=[backup_id])["Backups"],
                     "BackupNotFound"),
          lambda b: b == [], "backup deleted", reserve_s=620.0)
    fsx.delete_snapshot(SnapshotId=snapshot_id)
    _poll(ctx, _gone(lambda: fsx.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"],
                     "SnapshotNotFound"),
          lambda s: s == [], "snapshot deleted", reserve_s=600.0)
    _delete_file_system(fsx, fs_id)
    _poll(ctx, _gone(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"],
                     "FileSystemNotFound"),
          lambda f: f == [], "file system deleted", reserve_s=60.0)
    _delete_security_group(ctx, ec2, sg_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
