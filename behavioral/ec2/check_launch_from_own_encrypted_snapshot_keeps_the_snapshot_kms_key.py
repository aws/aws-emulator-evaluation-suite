"""launch-from-own-encrypted-snapshot-keeps-the-snapshot-kms-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-from-own-encrypted-snapshot-keeps-the-snapshot-kms-key"
GROUP = "ebs-encryption"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_DEVICE = "/dev/sdf"


def _absorb_missing(undo, *codes):
    """A cleanup step: the resource's own not-found codes mean it is gone, anything else raises."""
    def step():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return step


def _settle(read, ok, what, budget_s):
    """Re-read until ``ok(value)`` holds; raise naming ``what`` once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _held_back(undo):
    """Retry ``undo`` while a released dependency still blocks it, up to 8 tries with backoff."""
    def step():
        for attempt in range(8):
            try:
                return undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 20))
    return step


def _instance(ec2, instance_id):
    """The instance record, or None while a new id is not yet readable."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _volume_state(ec2, volume_id):
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "gone"
        raise
    return vols[0]["State"] if vols else "gone"


def _drop_instance(ec2, instance_id, budget_s):
    """Terminate, then wait until every EBS volume it held is deleted too."""
    held = [
        m["Ebs"]["VolumeId"]
        for m in (_instance(ec2, instance_id) or {}).get("BlockDeviceMappings", [])
        if m.get("Ebs", {}).get("VolumeId")
    ]
    ec2.terminate_instances(InstanceIds=[instance_id])
    _settle(lambda: (_instance(ec2, instance_id) or {}).get("State", {}).get("Name"),
            lambda s: s == "terminated", "instance termination", budget_s)
    for vol in held:
        _settle(lambda v=vol: _volume_state(ec2, v), lambda s: s in ("gone", "deleted"),
                "deletion of a volume the instance held", budget_s)


def _drop_volume(ec2, volume_id, budget_s):
    ec2.delete_volume(VolumeId=volume_id)
    _settle(lambda: _volume_state(ec2, volume_id), lambda s: s in ("gone", "deleted"),
            "deletion of the source volume", budget_s)


def _retire_key(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _zone_for(ec2, itype):
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [itype]}]
    ):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered and z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, f"no available zone offers {itype}; offered in {sorted(offered)!r}"
    return zones[0]


def _base_image(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is visible in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances with no encryption parameters restores a snapshot the caller owns, encrypted
    under a customer key, to a volume encrypted under that same key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-encsnap-")
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    wait_s = max(60.0, min(420.0, left / 5))

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    key = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    key_arn = key["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn
    ), f"key ARN has shape {key_arn!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.47.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_absorb_missing(_held_back(lambda v=vpc_id: ec2.delete_vpc(VpcId=v)),
                                   "InvalidVpcID.NotFound"))
    zone = _zone_for(ec2, _TYPE)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.47.1.0/24", AvailabilityZone=zone,
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_absorb_missing(_held_back(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s)),
                                   "InvalidSubnetID.NotFound"))

    source = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True, KmsKeyId=key_arn,
        TagSpecifications=spec("volume"),
    )["VolumeId"]
    ctx.on_cleanup(_absorb_missing(lambda v=source: _drop_volume(ec2, v, wait_s),
                                   "InvalidVolume.NotFound"))
    _settle(lambda: _volume_state(ec2, source), lambda s: s == "available",
            "the source volume becoming available", wait_s)

    snap_id = ec2.create_snapshot(
        VolumeId=source, Description=label, TagSpecifications=spec("snapshot")
    )["SnapshotId"]
    ctx.on_cleanup(_absorb_missing(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s),
                                   "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"snapshot id shape {snap_id!r}"
    snap = _settle(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0],
                   lambda s: s["State"] == "completed", "snapshot completion", wait_s)
    assert snap["State"] == "completed", f"the snapshot ended {snap['State']!r}"
    assert snap["Encrypted"] is True and snap.get("KmsKeyId") == key_arn, (
        f"snapshot encryption reads Encrypted={snap.get('Encrypted')!r} under "
        f"{'the created key' if snap.get('KmsKeyId') == key_arn else 'another key'}"
    )

    launched = ec2.run_instances(
        ImageId=_base_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        BlockDeviceMappings=[
            {"DeviceName": _DEVICE, "Ebs": {"SnapshotId": snap_id, "DeleteOnTermination": True}}
        ],
        TagSpecifications=spec("instance") + spec("volume"),
    )["Instances"]
    instance_id = launched[0]["InstanceId"]
    ctx.on_cleanup(_absorb_missing(lambda i=instance_id: _drop_instance(ec2, i, wait_s),
                                   "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id shape {instance_id!r}"

    inst = _settle(lambda: _instance(ec2, instance_id),
                   lambda i: bool(i) and i["State"]["Name"] == "running",
                   "the instance reaching running", wait_s)
    assert inst["State"]["Name"] == "running", f"the instance ended {inst['State']['Name']!r}"
    mapped = [m for m in inst.get("BlockDeviceMappings", []) if m["DeviceName"] == _DEVICE]
    assert len(mapped) == 1, f"{_DEVICE} appears {len(mapped)} times in the instance's mappings"
    restored = mapped[0]["Ebs"]["VolumeId"]
    assert restored != source, "the instance reports the source volume itself at the device"

    vol = ec2.describe_volumes(VolumeIds=[restored])["Volumes"][0]
    assert vol.get("SnapshotId") == snap_id, (
        f"the restored volume was made from {'the snapshot' if vol.get('SnapshotId') == snap_id else vol.get('SnapshotId')!r}"
    )
    assert vol.get("Encrypted") is True, f"the restored volume reads Encrypted={vol.get('Encrypted')!r}"
    assert vol.get("KmsKeyId") == key_arn, (
        "the restored volume is encrypted under "
        f"{'no key' if not vol.get('KmsKeyId') else 'a key other than the snapshot key'}"
    )
    assert vol.get("Size") == 1, f"the restored volume is {vol.get('Size')!r} GiB, the snapshot 1 GiB"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
