"""openzfs-single-az-1-recovery-point-inferred-restore-metadata."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openzfs-single-az-1-recovery-point-inferred-restore-metadata"
GROUP = "restore-testing"
SERVICES = ["backup", "fsx"]

_CIDR = "10.42.0.0/16"
_GIB = 64
_DEPLOYMENT = "SINGLE_AZ_1"
_MBPS = 64
_BACKUP_POLICY = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
_CREATE_WAIT_S = 1500.0
_JOB_WAIT_S = 1200.0
_DELETE_WAIT_S = 900.0
_TRUST = {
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


def _cap(ctx, wait_s):
    """``wait_s``, shortened to what the check's budget still holds."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(wait_s, left - 60.0))


def _until(what, probe, wait_s):
    """Call ``probe`` with a backoff from 2 s until it returns a value; raise at the deadline."""
    deadline = time.monotonic() + wait_s
    delay = 2.0
    while True:
        got = probe()
        if got is not None:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen before the deadline")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _gone_fs(fsx, fsid):
    try:
        fsx.describe_file_systems(FileSystemIds=[fsid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return True
        raise
    return None


def _delete_fs_and_wait(fsx, fsid, wait_s):
    """Delete the file system with no final backup, then wait until FSx no longer lists it."""
    try:
        fsx.delete_file_system(FileSystemId=fsid, OpenZFSConfiguration={
            "SkipFinalBackup": True, "Options": ["DELETE_CHILD_VOLUMES_AND_SNAPSHOTS"]})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "FileSystemNotFound":
            raise
    _until(f"deletion of {fsid}", lambda: _gone_fs(fsx, fsid), wait_s)


def _gone_rp(bk, vault, arn):
    try:
        bk.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return None


def _delete_rp_and_wait(bk, vault, arn, wait_s):
    """Delete the recovery point and wait until the vault no longer holds it."""
    try:
        bk.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(f"deletion of the recovery point in {vault}", lambda: _gone_rp(bk, vault, arn), wait_s)


def _settle_job(bk, vault, job_id, wait_s):
    """Wait for the backup job to end, then delete the recovery point it made, if any."""
    ended = ("COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL")
    job = _until(f"backup job {job_id} to end",
                 lambda: (lambda j: j if j["State"] in ended else None)(
                     bk.describe_backup_job(BackupJobId=job_id)), wait_s)
    if job.get("RecoveryPointArn"):
        _delete_rp_and_wait(bk, vault, job["RecoveryPointArn"], wait_s)


def _drop_role(iam, name):
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=_BACKUP_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _network(ctx, ec2, label):
    """A VPC, security group and subnets owned by this check, one subnet per candidate zone."""
    tagset = [{"Key": "sim2real", "Value": label},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-bkfsx-")}]
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagset}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-bkfsx-"), VpcId=vpc,
        Description="sim2real-xsvc openzfs clients inside the vpc",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tagset}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    # OpenZFS needs NFS and its helper ports open to clients; only the VPC's own range is admitted.
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": _CIDR, "Description": "in-vpc nfs"}]}])
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available availability zone"
    subnets = []
    for i, zone in enumerate(zones[:3]):
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.42.{i + 1}.0/24", AvailabilityZone=zone,
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
                               )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sn: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sn)
    return sg, subnets, tagset


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """Restore testing infers a SINGLE_AZ_1 OpenZFS recovery point's metadata from its source:
    the SINGLE_AZ_1 deployment type, the source's 64 MBps throughput and no automatic backups.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing-inferred-metadata.html
    """
    bk = ctx.client("backup")
    fsx = ctx.client("fsx")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-bkfsx-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=role: _drop_role(iam, n))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BACKUP_POLICY)

    vault = ctx.unique_name("sim2real-xsvc-bkfsx-vault-")
    bk.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda v=vault: bk.delete_backup_vault(BackupVaultName=v),
                             "ResourceNotFoundException"))

    sg, subnets, tagset = _network(ctx, ec2, CHECK)
    fs, refusals = None, []
    for sn in subnets:
        try:
            fs = fsx.create_file_system(
                FileSystemType="OPENZFS", StorageCapacity=_GIB, SubnetIds=[sn],
                SecurityGroupIds=[sg], Tags=tagset,
                OpenZFSConfiguration={"DeploymentType": _DEPLOYMENT, "ThroughputCapacity": _MBPS,
                                      "AutomaticBackupRetentionDays": 0},
            )["FileSystem"]
        except ClientError as exc:
            refusals.append(exc.response["Error"]["Code"])
            continue
        break
    assert fs is not None, f"every candidate zone refused the OpenZFS file system: {refusals!r}"
    fsid = fs["FileSystemId"]
    ctx.on_cleanup(lambda i=fsid: _delete_fs_and_wait(fsx, i, _DELETE_WAIT_S))
    assert re.fullmatch(r"fs-[0-9a-f]{8,}", fsid), f"file system id has shape {fsid!r}"

    def _available():
        d = fsx.describe_file_systems(FileSystemIds=[fsid])["FileSystems"][0]
        assert d["Lifecycle"] != "FAILED", f"file system went FAILED: {d.get('FailureDetails')!r}"
        return d if d["Lifecycle"] == "AVAILABLE" else None

    live = _until(f"{fsid} becoming AVAILABLE", _available, _cap(ctx, _CREATE_WAIT_S))
    source_type = live["OpenZFSConfiguration"]["DeploymentType"]
    assert source_type == _DEPLOYMENT, f"file system reports deployment type {source_type!r}"

    job = bk.start_backup_job(BackupVaultName=vault, ResourceArn=live["ResourceARN"],
                              IamRoleArn=role_arn, RecoveryPointTags={"sim2real": CHECK})
    job_id = job["BackupJobId"]
    ctx.on_cleanup(lambda j=job_id: _settle_job(bk, vault, j, _DELETE_WAIT_S))
    assert re.fullmatch(r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", job_id), (
        f"backup job id has shape {job_id!r}")

    def _completed():
        j = bk.describe_backup_job(BackupJobId=job_id)
        assert j["State"] not in ("FAILED", "ABORTED", "EXPIRED"), (
            f"backup job ended {j['State']!r}: {j.get('StatusMessage')!r}")
        return j if j["State"] == "COMPLETED" else None

    done = _until("the backup job completing", _completed, _cap(ctx, _JOB_WAIT_S))
    assert done["ResourceType"] == "FSx", f"backup job resource type {done['ResourceType']!r}"
    rp_arn = done["RecoveryPointArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:fsx:{re.escape(ctx.region)}:{ctx.account}:backup/backup-[0-9a-f]{{8,}}",
        rp_arn), f"recovery point ARN has shape {rp_arn!r}"

    inferred = bk.get_restore_testing_inferred_metadata(
        BackupVaultName=vault, RecoveryPointArn=rp_arn)["InferredMetadata"]
    zfs_key = [k for k in inferred if k.lower() == "openzfsconfiguration"]
    assert len(zfs_key) == 1, f"inferred metadata has no OpenZFS configuration: {inferred!r}"
    # AWS Backup treats restore metadata keys case-insensitively, so they are compared lowered.
    zfs = {k.lower(): v for k, v in json.loads(inferred[zfs_key[0]]).items()}
    assert zfs.get("deploymenttype") == source_type, (
        f"inferred deployment type {zfs.get('deploymenttype')!r}, source is {source_type!r}: {zfs!r}")
    assert str(zfs.get("throughputcapacity")) == str(_MBPS), (
        f"inferred throughput {zfs.get('throughputcapacity')!r}, source is {_MBPS}: {zfs!r}")
    assert str(zfs.get("automaticbackupretentiondays")) == "0", (
        f"inferred automatic backup retention {zfs.get('automaticbackupretentiondays')!r}: {zfs!r}")

    # Tear down in the body so the file system's minutes-long delete is not left to cleanup.
    _delete_rp_and_wait(bk, vault, rp_arn, _cap(ctx, _DELETE_WAIT_S))
    _delete_fs_and_wait(fsx, fsid, _cap(ctx, _DELETE_WAIT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
