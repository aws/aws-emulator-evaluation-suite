"""fsx-delete-backup-of-aws-backup-recovery-point-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fsx-delete-backup-of-aws-backup-recovery-point-rejected"
GROUP = "recovery-point-ownership"
SERVICES = ["backup", "fsx"]

_CIDR = "10.43.0.0/16"
_SIZE_GIB = 64
_THROUGHPUT = 64
_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
_MANAGED_REFUSAL = (
    "This backup is managed by the AWS Backup service and cannot be deleted via FSx APIs. "
    "If you wish to delete this backup, please do so via the AWS Backup console or API.")
_FS_WAIT_S = 1500.0
_STEP_WAIT_S = 900.0
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _within(ctx, wait_s):
    """``wait_s`` or less, so a wait never outlasts the check's remaining budget."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(wait_s, left - 60.0))


def _wait_for(label, check, wait_s):
    """Poll ``check`` (backing off from 2 s) until it returns non-None; raise at the deadline."""
    stop = time.monotonic() + wait_s
    pause = 2.0
    while True:
        value = check()
        if value is not None:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {label}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _backup_lifecycle(fsx, backup_id):
    """The FSx backup's Lifecycle, or ``"GONE"`` once FSx answers BackupNotFound."""
    try:
        return fsx.describe_backups(BackupIds=[backup_id])["Backups"][0]["Lifecycle"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "BackupNotFound":
            return "GONE"
        raise


def _remove_file_system(fsx, fsid, wait_s):
    """Delete without a final backup and wait until FSx reports the file system absent."""
    try:
        fsx.delete_file_system(FileSystemId=fsid, OpenZFSConfiguration={
            "SkipFinalBackup": True, "Options": ["DELETE_CHILD_VOLUMES_AND_SNAPSHOTS"]})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "FileSystemNotFound":
            raise

    def _absent():
        try:
            fsx.describe_file_systems(FileSystemIds=[fsid])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return True
            raise
        return None

    _wait_for(f"{fsid} to be deleted", _absent, wait_s)


def _remove_recovery_point(bk, fsx, vault, arn, wait_s):
    """Delete the recovery point through AWS Backup and wait until FSx no longer has the backup."""
    try:
        bk.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    backup_id = arn.rsplit("/", 1)[-1]
    _wait_for(f"{backup_id} to leave FSx",
              lambda: True if _backup_lifecycle(fsx, backup_id) == "GONE" else None, wait_s)


def _end_job(bk, fsx, vault, job_id, wait_s):
    """Let the backup job reach a final state, then remove the recovery point it produced."""
    final = ("COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL")

    def _final():
        j = bk.describe_backup_job(BackupJobId=job_id)
        return j if j["State"] in final else None

    job = _wait_for(f"backup job {job_id} to finish", _final, wait_s)
    if job.get("RecoveryPointArn"):
        _remove_recovery_point(bk, fsx, vault, job["RecoveryPointArn"], wait_s)


def _remove_role(iam, name):
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _owned_network(ctx, ec2):
    """A tagged VPC, security group and up to three subnets, each in its own zone."""
    labels = [{"Key": "sim2real", "Value": CHECK},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-fsxrp-")}]
    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": labels}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-fsxrp-"), VpcId=vpc_id,
        Description="sim2real-xsvc file system clients in this vpc",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    # The file system's NFS ports are reachable from the VPC's own range only.
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": _CIDR, "Description": "vpc-local nfs"}]}])
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no availability zone in the region is available"
    subnet_ids = []
    for n, zone in enumerate(zones[:3]):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.43.{n + 10}.0/24",
                                AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnet_ids.append(sid)
    return group, subnet_ids, labels


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """FSx deletes its own user-initiated backup but refuses DeleteBackup on one AWS Backup made;
    that backup stays AVAILABLE until its recovery point is deleted through AWS Backup.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/deleting-backups.html
    """
    bk = ctx.client("backup")
    fsx = ctx.client("fsx")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-fsxrp-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=role: _remove_role(iam, n))
    iam.attach_role_policy(RoleName=role, PolicyArn=_POLICY_ARN)

    vault = ctx.unique_name("sim2real-xsvc-fsxrp-vault-")
    bk.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda v=vault: bk.delete_backup_vault(BackupVaultName=v),
                             "ResourceNotFoundException"))

    group, subnet_ids, labels = _owned_network(ctx, ec2)
    created, codes = None, []
    for sid in subnet_ids:
        try:
            created = fsx.create_file_system(
                FileSystemType="OPENZFS", StorageCapacity=_SIZE_GIB, SubnetIds=[sid],
                SecurityGroupIds=[group], Tags=labels,
                OpenZFSConfiguration={"DeploymentType": "SINGLE_AZ_1",
                                      "ThroughputCapacity": _THROUGHPUT,
                                      "AutomaticBackupRetentionDays": 0},
            )["FileSystem"]
        except ClientError as exc:
            codes.append(exc.response["Error"]["Code"])
            continue
        break
    assert created is not None, f"no candidate zone accepted the file system: {codes!r}"
    fsid = created["FileSystemId"]
    ctx.on_cleanup(lambda i=fsid: _remove_file_system(fsx, i, _STEP_WAIT_S))
    assert re.fullmatch(r"fs-[0-9a-f]{8,}", fsid), f"file system id has shape {fsid!r}"

    def _ready():
        d = fsx.describe_file_systems(FileSystemIds=[fsid])["FileSystems"][0]
        assert d["Lifecycle"] != "FAILED", f"file system FAILED: {d.get('FailureDetails')!r}"
        return d if d["Lifecycle"] == "AVAILABLE" else None

    fs = _wait_for(f"{fsid} to become AVAILABLE", _ready, _within(ctx, _FS_WAIT_S))

    # Control: a backup FSx itself made is deleted by the same DeleteBackup call.
    own = fsx.create_backup(FileSystemId=fsid, Tags=labels)["Backup"]
    own_id = own["BackupId"]
    ctx.on_cleanup(_teardown(lambda b=own_id: fsx.delete_backup(BackupId=b), "BackupNotFound"))
    assert re.fullmatch(r"backup-[0-9a-f]{8,}", own_id), f"backup id has shape {own_id!r}"
    _wait_for(f"{own_id} to become AVAILABLE",
              lambda: True if _backup_lifecycle(fsx, own_id) == "AVAILABLE" else None,
              _within(ctx, _STEP_WAIT_S))
    own_type = fsx.describe_backups(BackupIds=[own_id])["Backups"][0]["Type"]
    assert own_type == "USER_INITIATED", f"FSx-made backup has type {own_type!r}"
    fsx.delete_backup(BackupId=own_id)
    _wait_for(f"{own_id} to be deleted",
              lambda: True if _backup_lifecycle(fsx, own_id) == "GONE" else None,
              _within(ctx, _STEP_WAIT_S))

    job = bk.start_backup_job(BackupVaultName=vault, ResourceArn=fs["ResourceARN"],
                              IamRoleArn=role_arn, RecoveryPointTags={"sim2real": CHECK})
    job_id = job["BackupJobId"]
    ctx.on_cleanup(lambda j=job_id: _end_job(bk, fsx, vault, j, _STEP_WAIT_S))
    assert re.fullmatch(r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", job_id), (
        f"backup job id has shape {job_id!r}")

    def _job_done():
        j = bk.describe_backup_job(BackupJobId=job_id)
        assert j["State"] not in ("FAILED", "ABORTED", "EXPIRED"), (
            f"backup job ended {j['State']!r}: {j.get('StatusMessage')!r}")
        return j if j["State"] == "COMPLETED" else None

    rp_arn = _wait_for("the backup job to complete", _job_done,
                       _within(ctx, _STEP_WAIT_S))["RecoveryPointArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:fsx:{re.escape(ctx.region)}:{ctx.account}:backup/backup-[0-9a-f]{{8,}}",
        rp_arn), f"recovery point ARN has shape {rp_arn!r}"
    managed_id = rp_arn.rsplit("/", 1)[-1]
    managed = fsx.describe_backups(BackupIds=[managed_id])["Backups"][0]
    assert (managed["Type"], managed["Lifecycle"]) == ("AWS_BACKUP", "AVAILABLE"), (
        f"AWS Backup's backup reads as {(managed['Type'], managed['Lifecycle'])!r} in FSx")

    got = _refusal(lambda: fsx.delete_backup(BackupId=managed_id))
    assert got == ("BadRequest", _MANAGED_REFUSAL), (
        f"DeleteBackup of the AWS Backup recovery point answered {got!r}")
    after = _backup_lifecycle(fsx, managed_id)
    assert after == "AVAILABLE", f"after the refused delete the backup reads {after!r}"

    bk.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp_arn)
    _wait_for(f"{managed_id} to leave FSx after its recovery point was deleted",
              lambda: _backup_lifecycle(fsx, managed_id) == "GONE" or None,
              _within(ctx, _STEP_WAIT_S))

    # The file system's minutes-long delete runs in the body, not in cleanup.
    _remove_file_system(fsx, fsid, _within(ctx, _STEP_WAIT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
