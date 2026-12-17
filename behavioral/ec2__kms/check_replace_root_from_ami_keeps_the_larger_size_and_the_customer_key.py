"""replace-root-from-ami-keeps-the-larger-size-and-the-customer-key."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-from-ami-keeps-the-larger-size-and-the-customer-key"
GROUP = "root-volume-replacement"
SERVICES = ["ec2", "kms"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_EXTRA_GIB = 2


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()``: only the resource's own not-found codes count as deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, ready, what: str, budget_s: float):
    """Poll ``read()`` until ``ready(value)``; raises naming ``what`` once the budget is spent."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 240.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_while_dependent(fn, budget_s: float = 240.0) -> None:
    """Retry a network delete while a terminated instance still holds its interface."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    fn()


def _volume_state(ec2, volume_id: str):
    try:
        return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return None
        raise


def _drop_volume(ec2, volume_id: str, budget_s: float = 240.0) -> None:
    """Delete ``volume_id`` once it is detached, and wait until EC2 no longer knows it."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _volume_state(ec2, volume_id)
        if state is None:
            return
        if state == "available":
            _gone_ok(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")()
        if time.monotonic() > deadline:
            raise AssertionError(f"volume still {state!r} after {budget_s:.0f}s of teardown")
        time.sleep(2)


def _retire_instance(ec2, instance_id: str, first_root: str) -> None:
    """Terminate the instance, then remove every root volume it held, so the key outlives them."""
    held = {first_root}
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        found = []
    for reservation in found:
        for inst in reservation["Instances"]:
            for mapping in inst.get("BlockDeviceMappings", []):
                held.add(mapping["Ebs"]["VolumeId"])
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    for volume_id in sorted(held):
        _drop_volume(ec2, volume_id)


def _own_key(ctx, kms) -> str:
    meta = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-rootkey-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_gone_ok(
        lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    arn = meta.get("Arn")
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/"
        + re.escape(meta["KeyId"]), arn), f"the new key's ARN has an unexpected form: {arn!r}"
    return arn


def _own_subnet(ctx, ec2, name: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offered in {sorted(offered)!r}"
    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_while_dependent(lambda: ec2.delete_vpc(VpcId=v)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.4.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _delete_while_dependent(
        lambda: ec2.delete_subnet(SubnetId=s)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"
    return subnet_id


def _root_volume_id(ec2, instance_id: str, device: str) -> str:
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    ids = [m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", [])
           if m.get("DeviceName") == device]
    assert len(ids) == 1, f"the instance maps {len(ids)} volumes at its root device {device!r}"
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", ids[0]), f"root volume id {ids[0]!r}"
    return ids[0]


def _own_image(ctx, ec2, source: dict, zone: str, key_arn: str, gib: int, name: str):
    """Register an AMI whose root snapshot is taken from a ``gib`` GiB copy of the source root."""
    device = source["RootDeviceName"]
    source_snap = [m for m in source["BlockDeviceMappings"]
                   if m.get("DeviceName") == device][0]["Ebs"]["SnapshotId"]
    volume_id = ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=source_snap, Size=gib, VolumeType="gp3",
        Encrypted=True, KmsKeyId=key_arn, TagSpecifications=_tagged("volume", name))["VolumeId"]
    ctx.on_cleanup(lambda v=volume_id: _drop_volume(ec2, v))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id {volume_id!r}"
    state = _wait_for(ctx, lambda: _volume_state(ec2, volume_id),
                      lambda s: s in ("available", "error", None), "an available volume", 300.0)
    assert state == "available", f"the larger root copy ended {state!r}, expected 'available'"
    snap_id = ec2.create_snapshot(
        VolumeId=volume_id, TagSpecifications=_tagged("snapshot", name))["SnapshotId"]
    ctx.on_cleanup(_gone_ok(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s),
                            "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"snap id {snap_id!r}"
    state = _wait_for(
        ctx, lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
        lambda s: s in ("completed", "error"), "a terminal snapshot state", 900.0)
    assert state == "completed", f"the root snapshot ended {state!r}, expected 'completed'"
    extra = {"BootMode": source["BootMode"]} if source.get("BootMode") else {}
    image_id = ec2.register_image(
        Name=name, Architecture=source["Architecture"], RootDeviceName=device,
        VirtualizationType="hvm", EnaSupport=True, **extra,
        BlockDeviceMappings=[{"DeviceName": device, "Ebs": {
            "SnapshotId": snap_id, "VolumeSize": gib, "VolumeType": "gp3",
            "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("image", name),
    )["ImageId"]
    ctx.on_cleanup(_gone_ok(lambda i=image_id: ec2.deregister_image(ImageId=i),
                            "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"image id {image_id!r}"
    state = _wait_for(
        ctx, lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
        lambda s: s in ("available", "failed", "invalid", "error"), "a terminal image state", 600.0)
    assert state == "available", f"the registered image ended {state!r}, expected 'available'"
    mapped = [m["Ebs"]["VolumeSize"] for m in ec2.describe_images(
        ImageIds=[image_id])["Images"][0]["BlockDeviceMappings"] if m.get("DeviceName") == device]
    assert mapped == [gib], f"the registered image maps its root at {mapped!r} GiB, expected {gib}"
    return image_id, snap_id


def _replace_from(ctx, ec2, instance_id: str, device: str, image_id: str, name: str) -> dict:
    """Replace the root from ``image_id``; return the new root volume once the task succeeds."""
    old_root = _root_volume_id(ec2, instance_id, device)
    task_id = ec2.create_replace_root_volume_task(
        InstanceId=instance_id, ImageId=image_id, DeleteReplacedRootVolume=True,
        TagSpecifications=_tagged("replace-root-volume-task", name),
    )["ReplaceRootVolumeTask"]["ReplaceRootVolumeTaskId"]
    assert re.fullmatch(r"replacevol-[0-9a-f]{17}", task_id), f"task id {task_id!r}"
    final = _wait_for(
        ctx,
        lambda: ec2.describe_replace_root_volume_tasks(
            ReplaceRootVolumeTaskIds=[task_id])["ReplaceRootVolumeTasks"][0]["TaskState"],
        lambda s: s in ("succeeded", "failed", "failed-detached"),
        "a terminal replacement task state", 1200.0)
    assert final == "succeeded", f"the replacement task ended {final!r}, expected 'succeeded'"
    new_root = _wait_for(ctx, lambda: _root_volume_id(ec2, instance_id, device),
                         lambda v: v != old_root, "a new root volume id", 120.0)
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert inst["ImageId"] == image_id, "the instance does not report the replacing image"
    gone = _wait_for(ctx, lambda: _volume_state(ec2, old_root), lambda s: s is None,
                     "deletion of the replaced root volume", 300.0)
    assert gone is None, f"the replaced root volume is still {gone!r}"
    return ec2.describe_volumes(VolumeIds=[new_root])["Volumes"][0]


def _assert_root(ctx, kms, replaced: dict, instance_id: str, gib: int, snap_id: str,
                 volume_type: str, key_arn: str, case: str) -> None:
    assert replaced["Size"] == gib, (
        f"{case}: the replacement root is {replaced['Size']!r} GiB, expected {gib}")
    assert replaced.get("SnapshotId") == snap_id, (
        f"{case}: the replacement root was not created from the image's root snapshot")
    assert replaced["VolumeType"] == volume_type, (
        f"{case}: replacement type {replaced['VolumeType']!r}, original {volume_type!r}")
    assert replaced["Encrypted"] is True, f"{case}: replacement Encrypted={replaced['Encrypted']!r}"
    assert replaced.get("KmsKeyId") == key_arn, (
        f"{case}: the replacement root is not encrypted under the original root's own key")
    attached = [a for a in replaced.get("Attachments", []) if a.get("InstanceId") == instance_id]
    assert len(attached) == 1 and attached[0]["DeleteOnTermination"] is True, (
        f"{case}: replacement attachment {attached!r}; expected DeleteOnTermination True")
    key = kms.describe_key(KeyId=replaced["KmsKeyId"])["KeyMetadata"]
    assert (key["Arn"], key["KeyState"]) == (key_arn, "Enabled"), (
        f"{case}: KMS resolves the replacement's key to state {key['KeyState']!r}, "
        f"same key={key['Arn'] == key_arn}")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replacing an encrypted root volume from an AMI sizes the new root at the larger of the AMI
    root and the current root, restores the AMI's root snapshot, and keeps the original root's key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-xsvc-rrvami-")

    key_arn = _own_key(ctx, kms)
    subnet_id = _own_subnet(ctx, ec2, name)

    ami_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami_id), f"the AMI parameter held {ami_id!r}"
    image = ec2.describe_images(ImageIds=[ami_id])["Images"][0]
    device = image["RootDeviceName"]
    ami_root = [m for m in image["BlockDeviceMappings"] if m.get("DeviceName") == device]
    assert len(ami_root) == 1, f"the AMI maps {len(ami_root)} entries at its root {device!r}"
    ami_gib = ami_root[0]["Ebs"]["VolumeSize"]
    ami_snap = ami_root[0]["Ebs"]["SnapshotId"]
    larger_gib = ami_gib + _EXTRA_GIB

    launched = ec2.run_instances(
        ImageId=ami_id, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        MetadataOptions={"HttpTokens": "required"},
        BlockDeviceMappings=[{"DeviceName": device, "Ebs": {
            "VolumeSize": ami_gib, "VolumeType": "gp3", "Encrypted": True,
            "KmsKeyId": key_arn, "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    first_root = _root_volume_id(ec2, instance_id, device)
    ctx.on_cleanup(lambda i=instance_id, v=first_root: _retire_instance(ec2, i, v))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r}"

    before = ec2.describe_volumes(VolumeIds=[first_root])["Volumes"][0]
    assert (before["Size"], before["Encrypted"], before.get("KmsKeyId")) == (
        ami_gib, True, key_arn), (
        f"the launched root is {before['Size']!r} GiB, Encrypted={before['Encrypted']!r}, "
        f"key matches={before.get('KmsKeyId') == key_arn}; expected {ami_gib} GiB under the key")
    assert before.get("SnapshotId") == ami_snap, "the launched root is not from the AMI's snapshot"

    zone = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
        "Placement"]["AvailabilityZone"]
    own_ami, own_snap = _own_image(ctx, ec2, image, zone, key_arn, larger_gib, name)
    assert own_snap != ami_snap, "the registered image reuses the public image's root snapshot"

    grown = _replace_from(ctx, ec2, instance_id, device, own_ami, name)
    _assert_root(ctx, kms, grown, instance_id, larger_gib, own_snap, before["VolumeType"],
                 key_arn, f"AMI root {larger_gib} GiB over current root {ami_gib} GiB")

    kept = _replace_from(ctx, ec2, instance_id, device, ami_id, name)
    _assert_root(ctx, kms, kept, instance_id, larger_gib, ami_snap, before["VolumeType"],
                 key_arn, f"current root {larger_gib} GiB over AMI root {ami_gib} GiB")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
