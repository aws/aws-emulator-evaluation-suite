"""replace-root-volume-tasks-record-snapshot-and-image-sources."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-tasks-record-snapshot-and-image-sources"
GROUP = "root-volume-replacement"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_TERMINAL = ("succeeded", "failed", "failed-detached")


def _shaped(value: str, pattern: str) -> str:
    """``value`` when it is a whole match of the id ``pattern``; raise naming it otherwise."""
    assert re.fullmatch(pattern, value), f"{value!r} is not shaped like {pattern!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await(ctx, read, done, what: str, cap_s: float):
    """Poll ``read`` until ``done`` holds, inside the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    nap = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s; last {value!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 1.5)


def _two_newest_al2023(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    images.sort(key=lambda i: i["CreationDate"], reverse=True)
    assert len(images) >= 2, f"expected at least two Amazon Linux 2023 AMIs, found {len(images)}"
    return images[1], images[0]


def _zone_for(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"
    return usable[0]


def _delete_vpc_when_free(ec2, vpc_id: str) -> None:
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _delete_subnet_when_free(ec2, subnet_id: str) -> None:
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_kept_volume(ec2, volume_id: str, instance_id: str) -> None:
    """Delete a replaced root volume the task kept; one still attached goes with the instance."""
    try:
        vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    if any(a.get("InstanceId") == instance_id for a in vol.get("Attachments", [])):
        return
    _teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")()


def _instance(ec2, instance_id: str):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _root_volume(inst) -> str:
    root = inst["RootDeviceName"]
    ids = [m["Ebs"]["VolumeId"] for m in inst["BlockDeviceMappings"] if m["DeviceName"] == root]
    assert len(ids) == 1, f"expected one mapping at the root device {root!r}, got {ids!r}"
    return ids[0]


def _task(ec2, task_id: str):
    tasks = ec2.describe_replace_root_volume_tasks(ReplaceRootVolumeTaskIds=[task_id])[
        "ReplaceRootVolumeTasks"
    ]
    assert len(tasks) == 1, f"expected one task for its id, got {len(tasks)}"
    return tasks[0]


def _volume_state(ec2, volume_id: str) -> str:
    try:
        return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "not-found"
        raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A root volume replacement from a snapshot with DeleteReplacedRootVolume true, then one from
    a newer AMI with it false, each read back member by member; the instance takes a new root from
    that source, the first replaced volume is deleted and the second is kept.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-rrv-src-")

    def marked(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    launch_ami, newer_ami = _two_newest_al2023(ec2)
    zone = _zone_for(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=marked("vpc"))["Vpc"]["VpcId"]
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}")
    ctx.on_cleanup(lambda v=vpc_id: _delete_vpc_when_free(ec2, v))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.77.4.0/24",
        AvailabilityZone=zone,
        TagSpecifications=marked("subnet"),
    )["Subnet"]["SubnetId"]
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}")
    ctx.on_cleanup(lambda s=subnet_id: _delete_subnet_when_free(ec2, s))

    instance_id = ec2.run_instances(
        ImageId=launch_ami["ImageId"],
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=marked("instance") + marked("volume"),
    )["Instances"][0]["InstanceId"]
    _shaped(instance_id, r"i-[0-9a-f]{8,17}")
    ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i))

    def instance_read():
        try:
            return _instance(ec2, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return {}
            raise

    inst = _await(
        ctx,
        instance_read,
        lambda i: i.get("State", {}).get("Name") == "running",
        "instance running",
        600,
    )
    original_root = _root_volume(inst)

    snap_id = ec2.create_snapshot(
        VolumeId=original_root,
        Description=f"{label} root",
        TagSpecifications=marked("snapshot"),
    )["SnapshotId"]
    _shaped(snap_id, r"snap-[0-9a-f]{8,17}")
    ctx.on_cleanup(
        _teardown(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")
    )
    _await(
        ctx,
        lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
        lambda s: s == "completed",
        "root snapshot completed",
        900,
    )

    # Source one: the snapshot, with the replaced volume deleted.
    first = ec2.create_replace_root_volume_task(
        InstanceId=instance_id,
        SnapshotId=snap_id,
        DeleteReplacedRootVolume=True,
        TagSpecifications=marked("replace-root-volume-task"),
    )["ReplaceRootVolumeTask"]
    first_id = _shaped(first["ReplaceRootVolumeTaskId"], r"replacevol-[0-9a-f]+")
    done1 = _await(
        ctx, lambda: _task(ec2, first_id), lambda t: t["TaskState"] in _TERMINAL, "snapshot task", 900
    )
    got1 = {k: done1.get(k) for k in ("InstanceId", "SnapshotId", "DeleteReplacedRootVolume", "TaskState")}
    want1 = {
        "InstanceId": instance_id,
        "SnapshotId": snap_id,
        "DeleteReplacedRootVolume": True,
        "TaskState": "succeeded",
    }
    assert got1 == want1, f"snapshot task reads {got1!r}, expected {want1!r}"
    assert "ImageId" not in done1, f"a snapshot-sourced task names no image; got {done1.get('ImageId')!r}"

    # The instance's view of its block devices converges after the task reports success.
    after_first = _await(
        ctx,
        lambda: _instance(ec2, instance_id),
        lambda i: _root_volume(i) != original_root,
        "instance shows a new root after the snapshot task",
        300,
    )
    second_root_id = _root_volume(after_first)
    second_root = ec2.describe_volumes(VolumeIds=[second_root_id])["Volumes"][0]
    assert second_root.get("SnapshotId") == snap_id, (
        f"the new root should be restored from the task's snapshot; it names "
        f"{'a different snapshot' if second_root.get('SnapshotId') else 'no snapshot'}"
    )
    gone = _await(
        ctx,
        lambda: _volume_state(ec2, original_root),
        lambda s: s in ("not-found", "deleted"),
        "replaced root deleted",
        300,
    )
    assert gone in ("not-found", "deleted"), f"replaced root state {gone!r}"

    # Source two: a newer AMI of the same architecture, with the replaced volume kept.
    ctx.on_cleanup(lambda v=second_root_id: _delete_kept_volume(ec2, v, instance_id))
    second = ec2.create_replace_root_volume_task(
        InstanceId=instance_id,
        ImageId=newer_ami["ImageId"],
        DeleteReplacedRootVolume=False,
        TagSpecifications=marked("replace-root-volume-task"),
    )["ReplaceRootVolumeTask"]
    second_id = _shaped(second["ReplaceRootVolumeTaskId"], r"replacevol-[0-9a-f]+")
    done2 = _await(
        ctx, lambda: _task(ec2, second_id), lambda t: t["TaskState"] in _TERMINAL, "image task", 900
    )
    got2 = {k: done2.get(k) for k in ("InstanceId", "ImageId", "DeleteReplacedRootVolume", "TaskState")}
    want2 = {
        "InstanceId": instance_id,
        "ImageId": newer_ami["ImageId"],
        "DeleteReplacedRootVolume": False,
        "TaskState": "succeeded",
    }
    assert got2 == want2, f"image task reads {got2!r}, expected {want2!r}"

    after_second = _await(
        ctx,
        lambda: _instance(ec2, instance_id),
        lambda i: i["ImageId"] == newer_ami["ImageId"]
        and _root_volume(i) not in (original_root, second_root_id),
        "instance shows the replacement AMI and a new root after the image task",
        300,
    )
    third_root_id = _root_volume(after_second)
    ami_root_snap = [
        m["Ebs"]["SnapshotId"]
        for m in newer_ami["BlockDeviceMappings"]
        if m["DeviceName"] == newer_ami["RootDeviceName"]
    ]
    third_root = ec2.describe_volumes(VolumeIds=[third_root_id])["Volumes"][0]
    assert [third_root.get("SnapshotId")] == ami_root_snap, (
        "the new root should be created from the AMI's root snapshot"
    )
    kept = _await(
        ctx,
        lambda: _volume_state(ec2, second_root_id),
        lambda s: s in ("available", "not-found", "deleted"),
        "kept volume detached",
        300,
    )
    assert kept == "available", f"with DeleteReplacedRootVolume false the old root stays; it is {kept!r}"

    listed = ec2.describe_replace_root_volume_tasks(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}]
    )["ReplaceRootVolumeTasks"]
    ids = sorted(t["ReplaceRootVolumeTaskId"] for t in listed)
    assert ids == sorted([first_id, second_id]), (
        f"the instance-id filter should list exactly the two tasks; got {len(ids)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
