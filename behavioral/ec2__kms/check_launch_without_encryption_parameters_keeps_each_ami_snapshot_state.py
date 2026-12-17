"""launch-without-encryption-parameters-keeps-each-ami-snapshot-state."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-without-encryption-parameters-keeps-each-ami-snapshot-state"
GROUP = "encryption"
SERVICES = ["ec2", "kms"]

_TYPE = "t3.micro"
_ROOT = "/dev/xvda"
_DATA = "/dev/xvdb"


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn`` and raises unless the error is one of ``gone``."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _wait(read, done, what: str, budget_s: float = 600.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _busy_undo(fn, gone: str):
    """A cleanup that waits out DependencyViolation (an ENI still releasing) with backoff."""

    def go() -> None:
        delay = 2.0
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone:
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)

    return go


def _volume_state(ec2, volume_id: str) -> str:
    try:
        return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "gone"
        raise


def _drop_volume(ec2, volume_id: str) -> None:
    """Delete a volume and wait until EC2 no longer holds it, so its key outlives it."""
    _undo(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")()
    _wait(lambda: _volume_state(ec2, volume_id), lambda s: s in ("gone", "deleted"),
          f"volume {volume_id} deleted")


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already pending key counts as done only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}: {sorted(offered)!r}"
    return zones[0]


def _snapshot_of(ctx, ec2, zone: str, spec, **encryption) -> str:
    """A completed snapshot of a fresh 1 GiB volume made with ``encryption``."""
    vol = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                            TagSpecifications=spec("volume"), **encryption)["VolumeId"]
    ctx.on_cleanup(lambda v=vol: _drop_volume(ec2, v))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"volume id has the wrong form: {vol!r}"
    _wait(lambda: _volume_state(ec2, vol), lambda s: s == "available", f"volume {vol} available")
    snap = ec2.create_snapshot(VolumeId=vol, TagSpecifications=spec("snapshot"))["SnapshotId"]
    ctx.on_cleanup(_undo(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                         "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"snapshot id has the wrong form: {snap!r}"
    _wait(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
          lambda s: s == "completed", f"snapshot {snap} completed")
    return snap


def _instance(ec2, instance_id: str):
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found and found[0]["Instances"] else None


def _terminate(ec2, instance_id: str, volume_ids: list) -> None:
    """Terminate, wait for 'terminated', then wait until its volumes are deleted too."""
    _undo(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
          "InvalidInstanceID.NotFound")()
    _wait(lambda: _instance(ec2, instance_id),
          lambda i: i is None or i["State"]["Name"] == "terminated",
          f"instance {instance_id} terminated")
    for vid in volume_ids:
        _wait(lambda v=vid: _volume_state(ec2, v), lambda s: s in ("gone", "deleted"),
              f"launched volume {vid} deleted")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch with no encryption parameters restores each AMI snapshot in its own state: the
    customer-key snapshot to a volume under that same key, the unencrypted one per EBS default.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-keepenc-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    key = kms.create_key(Description=f"{label} snapshot key",
                         Tags=[{"TagKey": "sim2real", "TagValue": label}])["KeyMetadata"]
    ctx.on_cleanup(lambda: _retire_key(kms, key["KeyId"]))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn), f"the key ARN has the wrong form: {key_arn!r}"

    zone = _zone(ec2)
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_busy_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"vpc id has the wrong form: {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_busy_undo(lambda: ec2.delete_subnet(SubnetId=subnet),
                              "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"subnet id has the wrong form: {subnet!r}")

    plain_snap = _snapshot_of(ctx, ec2, zone, spec)
    keyed_snap = _snapshot_of(ctx, ec2, zone, spec, Encrypted=True, KmsKeyId=key_arn)
    snaps = {s["SnapshotId"]: s for s in ec2.describe_snapshots(
        SnapshotIds=[plain_snap, keyed_snap])["Snapshots"]}
    assert snaps[keyed_snap]["Encrypted"] is True and snaps[keyed_snap]["KmsKeyId"] == key_arn, (
        f"the keyed snapshot must be encrypted under the check's key: {snaps[keyed_snap]!r}"
    )
    plain_encrypted = snaps[plain_snap]["Encrypted"]

    image = ec2.register_image(
        Name=label, Architecture="x86_64", VirtualizationType="hvm", EnaSupport=True,
        RootDeviceName=_ROOT, TagSpecifications=spec("image"),
        BlockDeviceMappings=[
            {"DeviceName": _ROOT, "Ebs": {"SnapshotId": plain_snap, "VolumeType": "gp3",
                                          "DeleteOnTermination": True}},
            {"DeviceName": _DATA, "Ebs": {"SnapshotId": keyed_snap, "VolumeType": "gp3",
                                          "DeleteOnTermination": True}},
        ])["ImageId"]
    ctx.on_cleanup(_undo(lambda: ec2.deregister_image(ImageId=image), "InvalidAMIID.NotFound",
                         "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"image id has the wrong form: {image!r}"

    by_default_before = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    default_key_before = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    launched: list = []
    iid = ec2.run_instances(ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                            SubnetId=subnet, TagSpecifications=spec("instance") + spec("volume"),
                            )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, iid, launched))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"instance id has the wrong form: {iid!r}"
    live = _wait(lambda: _instance(ec2, iid),
                 lambda i: i is not None and i["State"]["Name"] == "running"
                 and len([m for m in i.get("BlockDeviceMappings", []) if "Ebs" in m]) == 2,
                 f"instance {iid} running with both volumes mapped", budget_s=300.0)
    by_default_after = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    default_key_after = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    mapped = {m["DeviceName"]: m["Ebs"]["VolumeId"] for m in live["BlockDeviceMappings"]}
    launched.extend(mapped.values())
    assert set(mapped) == {_ROOT, _DATA}, f"the instance mapped {sorted(mapped)!r}"
    for vid in mapped.values():
        assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vid), f"volume id has the wrong form: {vid!r}"
    vols = {v["VolumeId"]: v for v in ec2.describe_volumes(
        VolumeIds=list(mapped.values()))["Volumes"]}
    root, data = vols[mapped[_ROOT]], vols[mapped[_DATA]]

    assert data["SnapshotId"] == keyed_snap, (
        f"{_DATA} must restore from the keyed snapshot, got {data['SnapshotId']!r}")
    assert (data["Encrypted"], data.get("KmsKeyId")) == (True, key_arn), (
        f"{_DATA} must stay under the snapshot's own key: "
        f"{(data['Encrypted'], data.get('KmsKeyId'))!r}")
    assert kms.describe_key(KeyId=data["KmsKeyId"])["KeyMetadata"]["Arn"] == key_arn, (
        "the key the volume names must resolve in KMS to the check's own key")

    assert root["SnapshotId"] == plain_snap, (
        f"{_ROOT} must restore from the unencrypted snapshot, got {root['SnapshotId']!r}")
    allowed = {plain_encrypted or by_default_before, plain_encrypted or by_default_after}
    assert root["Encrypted"] in allowed, (
        f"{_ROOT} encrypted={root['Encrypted']!r}; the snapshot was {plain_encrypted!r} and "
        f"encryption by default read {by_default_before!r} then {by_default_after!r}")
    if root["Encrypted"] is False:
        assert "KmsKeyId" not in root, f"an unencrypted volume named a key: {root!r}"
    else:
        defaults = {kms.describe_key(KeyId=k)["KeyMetadata"]["Arn"]
                    for k in {default_key_before, default_key_after}}
        assert key_arn not in defaults, "the check's own key must not be the EBS default key"
        assert root.get("KmsKeyId") in defaults, (
            f"{_ROOT} must be encrypted under the EBS default key {sorted(defaults)!r}: "
            f"{root.get('KmsKeyId')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
