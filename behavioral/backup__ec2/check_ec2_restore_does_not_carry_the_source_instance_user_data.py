"""ec2-restore-does-not-carry-the-source-instance-user-data."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-restore-does-not-carry-the-source-instance-user-data"
GROUP = "restore"
SERVICES = ["backup", "ec2"]

_TYPE = "t3.micro"
_LATEST_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_BACKUP_ENDED = {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}
_RESTORE_ENDED = {"COMPLETED", "FAILED", "ABORTED"}
_MARKER = "#!/bin/bash\necho launched-with-this-script\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 200.0))
    return time.monotonic() + cap


def _poll(read, done, label: str, until: float):
    """Call ``read`` until ``done`` holds for its value; at ``until`` fail quoting the last value."""
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > until:
            raise AssertionError(f"{label} never settled; last value {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _gone_instance(ec2, iid: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[iid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _backup_role(ctx, iam) -> str:
    """A role AWS Backup assumes to back up the instance and launch the restored one."""
    role = ctx.unique_name("sim2real-xsvc-rud-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    part = arn.split(":")[1]
    backup_policy = f"arn:{part}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
    iam.attach_role_policy(RoleName=role, PolicyArn=backup_policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=backup_policy), "NoSuchEntity"))
    launch = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:Describe*"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="launch-restored",
                        PolicyDocument=json.dumps(launch))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="launch-restored"),
        "NoSuchEntity"))
    return arn


def _forget_recovery_point(backup, vault: str, job_id: str, until: float) -> None:
    """Wait for the backup job to end, then delete its recovery point and see it gone."""
    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _BACKUP_ENDED, "backup job at cleanup", until)
    point = job.get("RecoveryPointArn")
    if not point:
        return
    try:
        backup.delete_recovery_point(BackupVaultName=vault, RecoveryPointArn=point)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def absent() -> bool:
        try:
            backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=point)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(absent, bool, "recovery point removal", time.monotonic() + 300)


def _forget_restored(backup, ec2, restore_id: str, until: float) -> None:
    job = _poll(lambda: backup.describe_restore_job(RestoreJobId=restore_id),
                lambda j: j["Status"] in _RESTORE_ENDED, "restore job at cleanup", until)
    made = job.get("CreatedResourceArn")
    if made:
        _gone_instance(ec2, made.rsplit("/", 1)[1])


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """An EC2 recovery point does not hold the instance's user data: the instance a restore
    launches has none, while the source instance still reads back the script it launched with.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-ec2.html
    """
    ec2 = ctx.client("ec2")
    backup = ctx.client("backup")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    role_arn = _backup_role(ctx, iam)
    part = role_arn.split(":")[1]

    have_type = {
        row["Location"] for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in have_type)
    assert zones, f"no available zone offers {_TYPE}"

    def tagspec(*kinds: str) -> list:
        return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}]} for k in kinds]

    vpc = ec2.create_vpc(CidrBlock="10.95.0.0/16", TagSpecifications=tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.95.2.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=tagspec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    vault = ctx.unique_name("sim2real-xsvc-rudvault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))

    image = ssm.get_parameter(Name=_LATEST_AL2023)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"parameter held {image!r}"
    source = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        UserData=_MARKER, MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=tagspec("instance", "volume"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _gone_instance(ec2, source))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", source), f"source instance id shaped {source!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[source], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def user_data(iid: str):
        attr = ec2.describe_instance_attribute(InstanceId=iid, Attribute="userData")["UserData"]
        return base64.b64decode(attr["Value"]).decode() if "Value" in attr else None

    assert user_data(source) == _MARKER, f"the source reads user data {user_data(source)!r}"

    # fixed-wait: AWS Backup cannot assume a role this new yet, and no API reports when it can
    time.sleep(10)
    job_id = None
    for attempt in range(6):
        try:
            job_id = backup.start_backup_job(
                BackupVaultName=vault, IamRoleArn=role_arn,
                ResourceArn=f"arn:{part}:ec2:{ctx.region}:{ctx.account}:instance/{source}",
                RecoveryPointTags={"sim2real": CHECK})["BackupJobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _forget_recovery_point(backup, vault, job_id, _deadline(ctx, 900)))

    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _BACKUP_ENDED, "instance backup job", _deadline(ctx, 1200))
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r}: {job.get('StatusMessage')!r}")
    assert re.fullmatch(rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::image/ami-[0-9a-f]{{8,17}}",
                        job["RecoveryPointArn"]), (
        f"the recovery point is shaped {job['RecoveryPointArn']!r}, not an image")

    restore_id = backup.start_restore_job(
        RecoveryPointArn=job["RecoveryPointArn"], IamRoleArn=role_arn, ResourceType="EC2",
        Metadata={"InstanceType": _TYPE, "SubnetId": subnet},
        CopySourceTagsToRestoredResource=True,
    )["RestoreJobId"]
    ctx.on_cleanup(lambda: _forget_restored(backup, ec2, restore_id, _deadline(ctx, 900)))

    ended = _poll(lambda: backup.describe_restore_job(RestoreJobId=restore_id),
                  lambda j: j["Status"] in _RESTORE_ENDED, "instance restore job",
                  _deadline(ctx, 900))
    assert ended["Status"] == "COMPLETED", (
        f"restore ended {ended['Status']!r}: {ended.get('StatusMessage')!r}")
    made = re.fullmatch(rf"arn:[^:]+:ec2:{re.escape(ctx.region)}:{ctx.account}:instance/"
                        r"(i-[0-9a-f]{8,17})", ended["CreatedResourceArn"])
    assert made, f"the restore created {ended['CreatedResourceArn']!r}, not an instance"
    restored = made.group(1)
    assert restored != source, "the restore reported the source instance instead of a new one"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[restored], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    got = user_data(restored)
    assert got is None, (
        f"the restored instance carries user data "
        f"{'equal to the source script' if got == _MARKER else repr(got)}, expected none")
    assert user_data(source) == _MARKER, "the source instance lost its user data"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
