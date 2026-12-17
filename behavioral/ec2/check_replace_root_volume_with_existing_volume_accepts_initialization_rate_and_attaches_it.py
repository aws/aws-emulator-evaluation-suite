"""replace-root-volume-with-existing-volume-accepts-initialization-rate-and-attaches-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-with-existing-volume-accepts-initialization-rate-and-attaches-it"
GROUP = "root-volume-replacement"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_REPLACEMENT_GIB = 12
_RATE_MAX_MIBPS = 300


def _wait(ctx, read, done, what: str, cap_s: float = 900.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 200.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _retry_in_use(fn, retry_code: str, label: str) -> None:
    """Run a delete until the holder lets go: bounded, with backoff; not-found means done."""
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != retry_code or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 30))
    raise AssertionError(f"{label} stayed in use")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _volume(ec2, volume_id: str):
    try:
        return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return None
        raise


def _instance(ec2, instance_id: str):
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0]


def _root_volume_id(instance: dict) -> str:
    root = [m for m in instance["BlockDeviceMappings"] if m["DeviceName"] == instance["RootDeviceName"]]
    assert len(root) == 1, f"root device {instance['RootDeviceName']!r} mapped {len(root)} times"
    return root[0]["Ebs"]["VolumeId"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A volume initialization rate one above the 300 MiB/s bound is refused when restoring the
    root to its launch state, but accepted and ignored when replacing it with an existing volume:
    that volume becomes root at its own size with no rate recorded, and the old root is deleted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-rrvol-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available"
    image = max(images, key=lambda i: i["CreationDate"])
    boot = [m for m in image["BlockDeviceMappings"] if m["DeviceName"] == image["RootDeviceName"]]
    assert boot and boot[0].get("Ebs", {}).get("SnapshotId"), f"the image has no EBS root: {image!r}"
    boot_snapshot = boot[0]["Ebs"]["SnapshotId"]
    assert boot[0]["Ebs"]["VolumeSize"] < _REPLACEMENT_GIB, f"image root size {boot[0]['Ebs']!r}"

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.187.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_in_use(lambda: ec2.delete_vpc(VpcId=vpc_id), "DependencyViolation", "vpc"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.187.6.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_in_use(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "DependencyViolation", "subnet"))

    # Created before the instance, so cleanup terminates the instance first and the volume,
    # whose delete-on-termination is not inherited, is deleted once it detaches.
    replacement = ec2.create_volume(
        AvailabilityZone=zones[0], SnapshotId=boot_snapshot, Size=_REPLACEMENT_GIB, VolumeType="gp3",
        TagSpecifications=spec("volume"),
    )["VolumeId"]
    ctx.on_cleanup(lambda vid=replacement: _retry_in_use(
        lambda: ec2.delete_volume(VolumeId=vid), "VolumeInUse", "replacement volume"))

    instance_id = ec2.run_instances(
        ImageId=image["ImageId"], InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=spec("instance") + spec("volume"),
    )["Instances"][0]["InstanceId"]

    def terminate(iid=instance_id) -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        _wait(ctx, lambda: (_instance(ec2, iid) or {"State": {"Name": "gone"}})["State"]["Name"],
              lambda s: s in ("terminated", "gone"), "cleanup termination", cap_s=600.0)

    ctx.on_cleanup(terminate)

    vol = _wait(ctx, lambda: _volume(ec2, replacement), lambda v: v is not None and v["State"] != "creating",
                "replacement volume creation")
    assert vol["State"] == "available", f"replacement volume reached {vol['State']!r}"
    inst = _wait(ctx, lambda: _instance(ec2, instance_id),
                 lambda i: i is not None and i["State"]["Name"] != "pending", "instance start")
    assert inst["State"]["Name"] == "running", f"instance reached {inst['State']['Name']!r}"
    original_root = _root_volume_id(inst)
    assert original_root != replacement, "the instance launched on the replacement volume"

    # Restoring to the launch state downloads snapshot blocks, so the rate bound applies there.
    over = _RATE_MAX_MIBPS + 1
    code, message = _refusal(lambda: ec2.create_replace_root_volume_task(
        InstanceId=instance_id, VolumeInitializationRate=over))
    assert (code, message) == ("InvalidParameterValue",
                               "The value specified for VolumeInitializationRate is not in the allowed range."), (
        f"a volume initialization rate of {over} MiB/s was refused with {(code, message)!r}"
    )
    pending = ec2.describe_replace_root_volume_tasks(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}])["ReplaceRootVolumeTasks"]
    assert pending == [], f"the refused request left {len(pending)} replacement task(s)"

    task = ec2.create_replace_root_volume_task(
        InstanceId=instance_id, VolumeId=replacement, VolumeInitializationRate=over,
        DeleteReplacedRootVolume=True, TagSpecifications=spec("replace-root-volume-task"),
    )["ReplaceRootVolumeTask"]
    assert task["InstanceId"] == instance_id, f"task names instance {task['InstanceId']!r}"
    task_id = task["ReplaceRootVolumeTaskId"]

    def task_state() -> str:
        found = ec2.describe_replace_root_volume_tasks(ReplaceRootVolumeTaskIds=[task_id])
        return found["ReplaceRootVolumeTasks"][0]["TaskState"]

    final = _wait(ctx, task_state, lambda s: s in ("succeeded", "failed", "failed-detached"),
                  "root volume replacement")
    assert final == "succeeded", f"the replacement task ended {final!r}"

    after = _wait(ctx, lambda: _instance(ec2, instance_id),
                  lambda i: _root_volume_id(i) == replacement, "instance root device mapping", cap_s=120.0)
    assert after["State"]["Name"] == "running", f"instance is {after['State']['Name']!r} after replacement"

    attached = _volume(ec2, replacement)
    assert attached["Size"] == _REPLACEMENT_GIB, (
        f"the attached root is {attached['Size']} GiB, not the {_REPLACEMENT_GIB} GiB it was created with"
    )
    assert attached.get("VolumeInitializationRate") is None, (
        f"the attached root records a rate of {attached['VolumeInitializationRate']!r} MiB/s; "
        "with an existing volume the requested rate is ignored"
    )
    links = [(a["InstanceId"], a["Device"]) for a in attached["Attachments"]]
    assert links == [(instance_id, after["RootDeviceName"])], (
        f"replacement volume attachments {links!r}, expected the instance's root device only"
    )

    gone = _wait(ctx, lambda: _volume(ec2, original_root), lambda v: v is None or v["State"] == "deleted",
                 "replaced root volume deletion", cap_s=300.0)
    assert gone is None or gone["State"] == "deleted", f"replaced root volume still {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
