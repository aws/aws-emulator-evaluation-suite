"""ec2-deregister-image-of-instance-recovery-point-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-deregister-image-of-instance-recovery-point-rejected"
GROUP = "ownership"
SERVICES = ["backup", "ec2"]

_TYPE = "t3.micro"
_LATEST_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_JOB_ENDED = {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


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


def _image_state(ec2, image_id: str) -> str:
    rows = ec2.describe_images(ImageIds=[image_id])["Images"]
    return rows[0]["State"] if rows else "absent"


def _drop_image(ec2, image_id: str) -> None:
    """Deregister an image this check made with EC2, together with its snapshots."""
    try:
        ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)
    except ClientError as exc:
        # a deregistered image answers Unavailable until it ages out, then NotFound
        if exc.response["Error"]["Code"] not in {"InvalidAMIID.NotFound",
                                                 "InvalidAMIID.Unavailable"}:
            raise


def _gone_instance(ec2, iid: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[iid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _forget_recovery_point(backup, vault: str, job_id: str, until: float) -> None:
    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_ENDED, "backup job at cleanup", until)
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """EC2 refuses DeregisterImage (AuthFailure) on the image an AWS Backup instance
    backup made, which stays available, while an image made with CreateImage deregisters.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/deleting-backups.html
    """
    ec2 = ctx.client("ec2")
    backup = ctx.client("backup")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    role = ctx.unique_name("sim2real-xsvc-dri-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    part = role_arn.split(":")[1]
    policy = f"arn:{part}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
    iam.attach_role_policy(RoleName=role, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy),
                             "NoSuchEntity"))

    offered = {
        row["Location"] for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}"

    def tagspec(*kinds: str) -> list:
        return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}]} for k in kinds]

    vpc = ec2.create_vpc(CidrBlock="10.94.0.0/16", TagSpecifications=tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.94.8.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=tagspec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    vault = ctx.unique_name("sim2real-xsvc-drivault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))

    base = ssm.get_parameter(Name=_LATEST_AL2023)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", base), f"parameter held {base!r}"
    iid = ec2.run_instances(
        ImageId=base, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=tagspec("instance", "volume"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _gone_instance(ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"instance id shaped {iid!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    own = ec2.create_image(
        InstanceId=iid, Name=ctx.unique_name("sim2real-xsvc-driimg-"), NoReboot=True,
        TagSpecifications=tagspec("image", "snapshot"))["ImageId"]
    ctx.on_cleanup(lambda: _drop_image(ec2, own))
    _poll(lambda: _image_state(ec2, own), lambda s: s in {"available", "failed"},
          "image made with CreateImage", _deadline(ctx, 900))

    # fixed-wait: AWS Backup cannot assume a role this new yet, and no API reports when it can
    time.sleep(10)
    job_id = None
    for attempt in range(6):
        try:
            job_id = backup.start_backup_job(
                BackupVaultName=vault, IamRoleArn=role_arn,
                ResourceArn=f"arn:{part}:ec2:{ctx.region}:{ctx.account}:instance/{iid}",
                RecoveryPointTags={"sim2real": CHECK})["BackupJobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _forget_recovery_point(backup, vault, job_id, _deadline(ctx, 900)))

    job = _poll(lambda: backup.describe_backup_job(BackupJobId=job_id),
                lambda j: j["State"] in _JOB_ENDED, "instance backup job", _deadline(ctx, 1200))
    assert job["State"] == "COMPLETED", (
        f"backup job ended {job['State']!r}: {job.get('StatusMessage')!r}")
    point = job["RecoveryPointArn"]
    found = re.fullmatch(rf"arn:[^:]+:ec2:{re.escape(ctx.region)}::image/(ami-[0-9a-f]{{8,17}})",
                         point)
    assert found, f"the recovery point is shaped {point!r}, not an image"
    managed = found.group(1)
    assert _image_state(ec2, managed) == "available", "the backup's image is not available"

    got = _refusal(lambda: ec2.deregister_image(ImageId=managed))
    expected = ("AuthFailure",
                "This image is managed by AWS Backup and cannot be deleted via EC2 APIs. "
                "To delete this image, please use the AWS Backup APIs, CLI, or console.")
    assert got == expected, f"DeregisterImage of the backup's image answered {got!r}"
    assert _image_state(ec2, managed) == "available", (
        f"after the refusal the backup's image is {_image_state(ec2, managed)!r}")
    kept = backup.describe_recovery_point(BackupVaultName=vault, RecoveryPointArn=point)
    assert kept["Status"] == "COMPLETED", f"recovery point is {kept['Status']!r} after the refusal"

    assert _image_state(ec2, own) == "available", "the CreateImage image did not become available"
    ec2.deregister_image(ImageId=own, DeleteAssociatedSnapshots=True)
    _poll(lambda: _image_state(ec2, own), lambda s: s == "absent",
          "deregistered CreateImage image", _deadline(ctx, 120))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
