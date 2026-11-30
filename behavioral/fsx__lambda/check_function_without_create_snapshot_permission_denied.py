"""function-without-create-snapshot-permission-denied."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-without-create-snapshot-permission-denied"
GROUP = "data-protection"
SERVICES = ["fsx", "lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_SNAPSHOT_GRANT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["fsx:CreateSnapshot", "fsx:TagResource"],
                   "Resource": "*"}],
}
# Well-formed, but no file system carries this volume.
_ABSENT_VOLUME = "fsvol-" + "0" * 16 + "9"

# The function reports FSx's answer instead of raising, so a refusal is read from its result.
_SRC = '''
import boto3
from botocore.exceptions import ClientError

fsx = boto3.client("fsx")


def handler(event, context):
    try:
        snap = fsx.create_snapshot(Name=event["name"], VolumeId=event["volume_id"])
    except ClientError as exc:
        return {"code": exc.response["Error"]["Code"], "message": exc.response["Error"]["Message"]}
    return {"snapshot_id": snap["Snapshot"]["SnapshotId"]}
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


def _ask(lam, fn: str, name: str, volume_id: str) -> dict:
    """Invoke the function for one CreateSnapshot request and return what FSx answered it."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps(
        {"name": name, "volume_id": volume_id}).encode())
    out = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the function failed: {out!r}"
    return out


def _wait(ctx, probe, accept, label: str, *, keep_s: float):
    """Re-run ``probe`` with a doubling pause up to 30 s until ``accept`` holds, or raise."""
    stop = time.monotonic() + max(60.0, (ctx.time_left() or 1800.0) - keep_s)
    nap = 2.0
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} never held; last read {seen!r}")
        time.sleep(nap)
        nap = min(nap * 2, 30.0)


def _absent_as_empty(probe, missing_code: str):
    """``probe`` with the resource's own not-found answer read as an empty list."""

    def guarded():
        try:
            return probe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise
            return []

    return guarded


def _remove_group(ctx, ec2, group_id: str) -> None:
    """Delete the group, backing off while a released interface still holds it."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            nap = min(2 ** attempt, 30)
            if code != "DependencyViolation" or (ctx.time_left() or 600.0) < nap + 10:
                raise
            time.sleep(nap)
    raise AssertionError("the security group was still in use after ten attempts")


def _drop_file_system(fsx, fs_id: str) -> None:
    fsx.delete_file_system(FileSystemId=fs_id, OpenZFSConfiguration={
        "SkipFinalBackup": True, "Options": ["DELETE_CHILD_VOLUMES_AND_SNAPSHOTS"]})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function whose role lacks fsx:CreateSnapshot is refused on a real volume and no snapshot
    appears; once the role grants it, the identical request creates the snapshot.

    Reference: https://docs.aws.amazon.com/fsx/latest/OpenZFSGuide/security-iam.html
    """
    iam, lam, fsx = ctx.client("iam"), ctx.client("lambda"), ctx.client("fsx")
    ec2, logs = ctx.client("ec2"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-zfsdeny-")
    name = ctx.unique_name("sim2real-xsvc-zfsdeny-snap-")

    net = ctx.network()
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-zfsdeny-sg-"), VpcId=net.vpc_id,
        Description="sim2real file system group admitting only its own members",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove_group(ctx, ec2, group_id))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[
        {"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": group_id}]}])

    fs_id = fsx.create_file_system(
        FileSystemType="OPENZFS", StorageCapacity=64, StorageType="SSD",
        SubnetIds=[net.subnet_ids[0]], SecurityGroupIds=[group_id],
        OpenZFSConfiguration={"DeploymentType": "SINGLE_AZ_1", "ThroughputCapacity": 64,
                              "AutomaticBackupRetentionDays": 0},
        Tags=[{"Key": "sim2real", "Value": CHECK},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-zfsdeny-fs-")}],
    )["FileSystem"]["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _drop_file_system(fsx, fs_id), "FileSystemNotFound"))

    role = ctx.unique_name("sim2real-xsvc-zfsdeny-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    fs = _wait(ctx, lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0],
               lambda f: f["Lifecycle"] == "AVAILABLE", "file system AVAILABLE", keep_s=600.0)
    volume_id = fs["OpenZFSConfiguration"]["RootVolumeId"]

    def on_volume() -> list:
        return fsx.describe_snapshots(
            Filters=[{"Name": "volume-id", "Values": [volume_id]}])["Snapshots"]

    denied = _ask(lam, fn, name, volume_id)
    if "snapshot_id" in denied:
        ctx.on_cleanup(_teardown(lambda: fsx.delete_snapshot(SnapshotId=denied["snapshot_id"]),
                                 "SnapshotNotFound"))
    want = ("AccessDeniedException",
            f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{fn} is not authorized to "
            f"perform: fsx:CreateSnapshot on resource: arn:aws:fsx:{ctx.region}:{ctx.account}:"
            f"snapshot/{volume_id}/* because no identity-based policy allows the fsx:CreateSnapshot "
            f"action")
    assert (denied.get("code"), denied.get("message")) == want, (
        f"the ungranted function got {denied!r}")
    held = on_volume()
    assert held == [], f"after the refusal the volume holds {len(held)} snapshot(s)"

    iam.put_role_policy(RoleName=role, PolicyName="fsx-snapshot",
                        PolicyDocument=json.dumps(_SNAPSHOT_GRANT))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="fsx-snapshot"),
                             "NoSuchEntity"))
    # The grant is seen once a request for a volume no file system carries reaches the lookup.
    probe = denied
    for attempt in range(8):
        probe = _ask(lam, fn, name, _ABSENT_VOLUME)
        if probe.get("code") != "AccessDeniedException":
            break
        time.sleep(min(2 ** attempt, 10))
    assert (probe.get("code"), probe.get("message")) == (
        "BadRequest", "Unable to create a snapshot because the volume was not found"), (
        f"the granted function asking for an absent volume got {probe!r}")

    granted = _ask(lam, fn, name, volume_id)
    assert "snapshot_id" in granted, f"the granted function got {granted!r}"
    snapshot_id = granted["snapshot_id"]
    ctx.on_cleanup(_teardown(lambda: fsx.delete_snapshot(SnapshotId=snapshot_id),
                             "SnapshotNotFound"))
    assert re.fullmatch(r"(fs)?volsnap-[0-9a-f]{8,}", snapshot_id), (
        f"snapshot id of length {len(snapshot_id)} lacks the volsnap- shape")
    snap = _wait(ctx, lambda: fsx.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0],
                 lambda s: s["Lifecycle"] == "AVAILABLE", "snapshot AVAILABLE", keep_s=560.0)
    assert (snap["Name"], snap["VolumeId"]) == (name, volume_id), (
        f"snapshot name match {snap['Name'] == name}, on the root volume "
        f"{snap['VolumeId'] == volume_id}")
    held = [s["SnapshotId"] for s in on_volume()]
    assert held == [snapshot_id], f"after the grant the volume holds {len(held)} snapshot(s)"

    # The snapshot, file system and its interface go before the cleanup budget starts.
    fsx.delete_snapshot(SnapshotId=snapshot_id)
    _wait(ctx, _absent_as_empty(
        lambda: fsx.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"], "SnapshotNotFound"),
          lambda s: s == [], "snapshot deleted", keep_s=520.0)
    _drop_file_system(fsx, fs_id)
    _wait(ctx, _absent_as_empty(
        lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"],
        "FileSystemNotFound"), lambda f: f == [], "file system deleted", keep_s=60.0)
    _remove_group(ctx, ec2, group_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
