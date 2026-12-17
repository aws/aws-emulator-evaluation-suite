"""launch-restores-an-owned-customer-key-snapshot-under-that-key-with-or-without-the-encrypted-flag."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-restores-an-owned-customer-key-snapshot-under-that-key-with-or-without-the-encrypted-flag"
GROUP = "encryption"
SERVICES = ["ec2", "kms"]

_TYPE = "t3.micro"
_PLAIN = "/dev/sdf"
_FLAGGED = "/dev/sdg"


def _undo(fn, *gone: str):
    """Run ``fn`` as a teardown; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_for(read, done, *, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key already pending deletion is accepted only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _key_arn_shape(ctx, arn: str) -> None:
    """Fail unless ``arn`` is a KMS key ARN in this Region and account."""
    want = rf"arn:aws:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    assert re.fullmatch(want, arn or ""), f"key ARN {arn!r} is not a KMS key ARN in this Region and account"


def _id_shape(prefix: str, value: str) -> None:
    """Fail unless ``value`` is an EC2 id of the form ``<prefix>-<hex>``."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]+", value or ""), f"{value!r} is not a {prefix}- id"


def _zone_for(ec2, itype: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {itype!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, "DescribeImages found no available Amazon Linux 2023 x86_64 image"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id: str, volume_ids: list[str]) -> None:
    """Terminate the instance and wait until it and its delete-on-termination volumes are gone."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
              ["Instances"][0]["State"]["Name"],
              lambda s: s == "terminated", what=f"instance {instance_id} terminated", budget_s=600)
    for vid in volume_ids:
        _wait_for(lambda v=vid: _volume_state(ec2, v), lambda s: s in ("gone", "deleted"),
                  what=f"volume {vid} deleted", budget_s=300)


def _instance(ec2, instance_id: str) -> dict:
    """The instance as described, or {} while a new id is not yet visible to DescribeInstances."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise
    return reservations[0]["Instances"][0] if reservations else {}


def _volume_state(ec2, volume_id: str) -> str:
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "gone"
        raise
    return vols[0]["State"] if vols else "gone"


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out the terminated instance's interface for up to 10 attempts."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _delete_volume(ec2, volume_id: str) -> None:
    ec2.delete_volume(VolumeId=volume_id)
    _wait_for(lambda: _volume_state(ec2, volume_id), lambda s: s in ("gone", "deleted"),
              what=f"volume {volume_id} deleted", budget_s=300)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch restores a snapshot this account encrypted under its own key to a volume under that
    same key, both with no encryption parameters and with Encrypted alone, never the EBS default key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html"""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-xsvc-ownsnap-")

    key = kms.create_key(Description=f"{name} launch restore key", KeySpec="SYMMETRIC_DEFAULT",
                         KeyUsage="ENCRYPT_DECRYPT",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_arn = key["Arn"]
    _key_arn_shape(ctx, key_arn)
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))

    zone = _zone_for(ec2, _TYPE)
    image_id = _amazon_linux(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.88.0.0/16",
                            TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.88.1.0/24", AvailabilityZone=zone,
                                  TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda s=subnet_id: _delete_subnet(ec2, s), "InvalidSubnetID.NotFound"))

    source_id = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True,
                                  KmsKeyId=key_arn,
                                  TagSpecifications=_labels("volume", name))["VolumeId"]
    _id_shape("vol", source_id)
    ctx.on_cleanup(_undo(lambda v=source_id: _delete_volume(ec2, v), "InvalidVolume.NotFound"))
    _wait_for(lambda: _volume_state(ec2, source_id), lambda s: s == "available",
              what=f"source volume {source_id} available", budget_s=300)

    snap_id = ec2.create_snapshot(VolumeId=source_id, Description=f"{name} source",
                                  TagSpecifications=_labels("snapshot", name))["SnapshotId"]
    _id_shape("snap", snap_id)
    ctx.on_cleanup(_undo(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s),
                         "InvalidSnapshot.NotFound"))
    snap = _wait_for(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0],
                     lambda s: s["State"] in ("completed", "error"),
                     what=f"snapshot {snap_id} completed", budget_s=900)
    assert snap["State"] == "completed", f"snapshot ended {snap['State']!r}"
    assert snap["Encrypted"] is True and snap.get("KmsKeyId") == key_arn, (
        f"snapshot Encrypted={snap['Encrypted']!r} KmsKeyId={snap.get('KmsKeyId')!r}, "
        f"expected the created key {key_arn!r}")

    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        BlockDeviceMappings=[
            {"DeviceName": _PLAIN, "Ebs": {"SnapshotId": snap_id, "DeleteOnTermination": True}},
            {"DeviceName": _FLAGGED, "Ebs": {"SnapshotId": snap_id, "Encrypted": True,
                                             "DeleteOnTermination": True}},
        ],
        TagSpecifications=_labels("instance", name) + _labels("volume", name))
    instance_id = launched["Instances"][0]["InstanceId"]
    _id_shape("i", instance_id)
    attached: list[str] = []
    ctx.on_cleanup(_undo(lambda i=instance_id: _terminate(ec2, i, attached),
                         "InvalidInstanceID.NotFound"))

    inst = _wait_for(
        lambda: _instance(ec2, instance_id),
        lambda i: i.get("State", {}).get("Name") in ("running", "terminated", "stopped"),
        what=f"instance {instance_id} running", budget_s=600)
    assert inst["State"]["Name"] == "running", f"instance ended {inst['State']['Name']!r}"
    by_device = {m["DeviceName"]: m["Ebs"]["VolumeId"] for m in inst["BlockDeviceMappings"]}
    assert _PLAIN in by_device and _FLAGGED in by_device, (
        f"instance mappings are {sorted(by_device)!r}, expected {_PLAIN!r} and {_FLAGGED!r}")
    for d in (_PLAIN, _FLAGGED):
        _id_shape("vol", by_device[d])
    attached.extend(by_device[d] for d in (_PLAIN, _FLAGGED))

    vols = {v["VolumeId"]: v for v in ec2.describe_volumes(
        VolumeIds=[by_device[_PLAIN], by_device[_FLAGGED]])["Volumes"]}
    managed = kms.describe_key(KeyId="alias/aws/ebs")["KeyMetadata"]["Arn"]
    for device in (_PLAIN, _FLAGGED):
        vol = vols[by_device[device]]
        assert vol.get("SnapshotId") == snap_id, (
            f"{device} volume restored from {vol.get('SnapshotId')!r}, expected {snap_id!r}")
        assert vol["Encrypted"] is True, f"{device} volume Encrypted={vol['Encrypted']!r}"
        assert vol.get("KmsKeyId") == key_arn, (
            f"{device} volume KmsKeyId {vol.get('KmsKeyId')!r}, expected the snapshot's key "
            f"{key_arn!r}; the EBS managed key would be {managed!r}")

    meta = kms.describe_key(KeyId=vols[by_device[_PLAIN]]["KmsKeyId"])["KeyMetadata"]
    assert meta["KeyManager"] == "CUSTOMER" and meta["KeyState"] == "Enabled", (
        f"the restored volumes' key reads KeyManager={meta['KeyManager']!r} "
        f"KeyState={meta['KeyState']!r}, expected an enabled customer managed key")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
