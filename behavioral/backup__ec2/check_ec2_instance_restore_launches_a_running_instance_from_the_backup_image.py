"""ec2-instance-restore-launches-a-running-instance-from-the-backup-image."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-instance-restore-launches-a-running-instance-from-the-backup-image"
GROUP = "restore"
SERVICES = ["backup", "ec2"]

_BACKUP_FINAL = {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}
_RESTORE_FINAL = {"COMPLETED", "FAILED", "ABORTED"}
_INSTANCE_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_RESTORE_ACTIONS = [
    "ec2:RunInstances",
    "ec2:CreateTags",
    "ec2:CreateVolume",
    "ec2:AttachVolume",
    "ec2:ModifyInstanceAttribute",
    "ec2:Describe*",
]


def _quietly_gone(undo, *gone: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _by(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 180.0))
    return time.monotonic() + cap


def _settle(read, ok, what: str, end: float):
    """Read until ``ok(value)``, backing off from 2 s; raise quoting the last read at ``end``."""
    nap = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 20.0)


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-bki-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = (f"arn:{arn.split(':')[1]}:iam::aws:policy/service-role/"
               "AWSBackupServiceRolePolicyForBackup")
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_quietly_gone(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"))
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": _RESTORE_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="restore-instances", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_quietly_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="restore-instances"),
        "NoSuchEntity"))
    return arn


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_recovery_point(backup, vault: str, job_id: str, end: float) -> None:
    job = _settle(lambda: backup.describe_backup_job(BackupJobId=job_id),
                  lambda j: j["State"] in _BACKUP_FINAL, "backup job before cleanup", end)
    rp = job.get("RecoveryPointArn")
    if not rp:
        return
    try:
        backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def gone() -> bool:
        try:
            backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=rp)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _settle(gone, bool, "recovery point deletion", time.monotonic() + 300)


def _drop_restored(backup, ec2, job_id: str, end: float) -> None:
    job = _settle(lambda: backup.describe_restore_job(RestoreJobId=job_id),
                  lambda j: j["Status"] in _RESTORE_FINAL, "restore job before cleanup", end)
    made = job.get("CreatedResourceArn")
    if made:
        _terminate(ec2, made.rsplit("/", 1)[1])


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """Restoring an EC2 recovery point launches a new instance from the backup's image that
    boots and passes its status checks, in the subnet and instance type the restore named.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-ec2.html
    """
    backup = ctx.client("backup")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    role_arn = _role(ctx, iam)
    partition = role_arn.split(":")[1]

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_INSTANCE_TYPE}; offered {sorted(offered)!r}"
    zone = usable[0]

    def tagged(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_quietly_gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zone,
        TagSpecifications=tagged("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_quietly_gone(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                 "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real restore check",
        VpcId=vpc_id, TagSpecifications=tagged("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_quietly_gone(lambda: ec2.delete_security_group(GroupId=sg_id),
                                 "InvalidGroup.NotFound"))

    vault = ctx.unique_name("sim2real-xsvc-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_quietly_gone(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                                 "ResourceNotFoundException"))

    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"AMI parameter held {image_id!r}"
    source_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id],
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=tagged("instance") + tagged("volume"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, source_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", source_id), f"instance id {source_id!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[source_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    source_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:instance/{source_id}"

    # fixed-wait: a new role's trust is not assumable by the service at once and no API reports it
    time.sleep(10)
    job_id = None
    for attempt in range(6):
        try:
            job_id = backup.start_backup_job(
                BackupVaultName=vault, ResourceArn=source_arn, IamRoleArn=role_arn,
                RecoveryPointTags={"sim2real": CHECK},
            )["BackupJobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _drop_recovery_point(backup, vault, job_id, _by(ctx, 900)))

    job = _settle(lambda: backup.describe_backup_job(BackupJobId=job_id),
                  lambda j: j["State"] in _BACKUP_FINAL, "EC2 backup job", _by(ctx, 1200))
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r}: {job.get('StatusMessage')!r}")
    rp_arn = job["RecoveryPointArn"]
    found = re.fullmatch(rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::image/(ami-[0-9a-f]{{8,17}})",
                         rp_arn)
    assert found, f"an EC2 recovery point is an image; got an ARN shaped {rp_arn!r}"
    backup_image = found.group(1)
    assert backup_image != image_id, "the recovery point named the launch AMI, not a new image"
    _terminate(ec2, source_id)

    metadata = {
        "InstanceType": _INSTANCE_TYPE,
        "SubnetId": subnet_id,
        "SecurityGroupIds": json.dumps([sg_id]),
    }
    restore_id = backup.start_restore_job(
        RecoveryPointArn=rp_arn, Metadata=metadata, IamRoleArn=role_arn, ResourceType="EC2",
        CopySourceTagsToRestoredResource=True,
    )["RestoreJobId"]
    ctx.on_cleanup(lambda: _drop_restored(backup, ec2, restore_id, _by(ctx, 900)))

    rjob = _settle(lambda: backup.describe_restore_job(RestoreJobId=restore_id),
                   lambda j: j["Status"] in _RESTORE_FINAL, "EC2 restore job", _by(ctx, 900))
    assert rjob["Status"] == "COMPLETED", (
        f"restore ended {rjob['Status']!r}: {rjob.get('StatusMessage')!r}")
    created = rjob["CreatedResourceArn"]
    made = re.fullmatch(
        rf"arn:[^:]+:ec2:{re.escape(ctx.region)}:{ctx.account}:instance/(i-[0-9a-f]{{8,17}})",
        created)
    assert made, f"the restore created a resource shaped {created!r}, not an instance"
    restored_id = made.group(1)
    assert restored_id != source_id, "the restore answered the source instance, not a new one"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[restored_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    inst = ec2.describe_instances(InstanceIds=[restored_id])["Reservations"][0]["Instances"][0]
    seen = (inst["ImageId"], inst["InstanceType"], inst["SubnetId"],
            sorted(g["GroupId"] for g in inst["SecurityGroups"]))
    assert seen == (backup_image, _INSTANCE_TYPE, subnet_id, [sg_id]), (
        f"restored instance runs image {'= backup' if seen[0] == backup_image else '!= backup'}, "
        f"type {seen[1]!r}, {'the' if seen[2] == subnet_id else 'another'} subnet, "
        f"{len(seen[3])} group(s); expected the backup image, {_INSTANCE_TYPE!r}, the named "
        "subnet and group")

    def checks() -> tuple:
        rows = ec2.describe_instance_status(InstanceIds=[restored_id])["InstanceStatuses"]
        if not rows:
            return ("none", "none")
        return (rows[0]["SystemStatus"]["Status"], rows[0]["InstanceStatus"]["Status"])

    status = _settle(checks, lambda s: "initializing" not in s and "none" not in s,
                     "restored instance status checks", _by(ctx, 600))
    assert status == ("ok", "ok"), f"restored instance status checks ended {status!r}"

    _terminate(ec2, restored_id)
    final = ec2.describe_instances(InstanceIds=[restored_id])["Reservations"][0]["Instances"][0]
    assert final["State"]["Name"] == "terminated", (
        f"restored instance is {final['State']['Name']!r} after terminate")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
