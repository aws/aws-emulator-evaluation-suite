"""replace-root-volume-with-a-prepared-cmk-volume-keeps-its-attributes-and-not-delete-on-termination."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-with-a-prepared-cmk-volume-keeps-its-attributes-and-not-delete-on-termination"
GROUP = "root-volume-replacement"
SERVICES = ["ec2", "kms"]

_TYPE = "t3.micro"
_CIDR = "10.84.0.0/16"
_SUBNET_CIDR = "10.84.8.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _make_key(ctx, kms, label: str) -> str:
    """A symmetric key of the check's own, scheduled for deletion as the last cleanup."""
    meta = kms.create_key(
        Description=f"sim2real {label}",
        Tags=[{"TagKey": "sim2real", "TagValue": label}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        meta["Arn"],
    ), f"CreateKey returned an ARN of an unexpected form: {meta['Arn']!r}"
    return meta["Arn"]


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _subnet(ctx, ec2, name: str) -> str:
    """An isolated VPC and subnet of the check's own: no gateway, no public address."""
    tag = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock=_SUBNET_CIDR,
        AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet)))
    return subnet


def _amazon_linux_image(ec2) -> dict:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert images, "DescribeImages found no Amazon-owned AL2023 x86_64 image"
    return max(images, key=lambda i: i["CreationDate"])


def _describe_instance(ec2, instance_id: str):
    """The instance, or None while a fresh id is not yet visible to DescribeInstances."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(
        lambda: _describe_instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "terminated",
        600,
        "the instance terminated",
    )


def _delete_when_free(delete, budget_s: float = 240.0) -> None:
    """Retry a network delete while a just-terminated instance still holds its interface."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    delete()


def _volumes_gone(ec2, name: str) -> None:
    """Delete every volume carrying this check's tag, then wait until none is left."""
    filters = [{"Name": "tag:sim2real", "Values": [name]}]
    for vol in ec2.describe_volumes(Filters=filters)["Volumes"]:
        if vol["State"] in ("available", "error"):
            try:
                ec2.delete_volume(VolumeId=vol["VolumeId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
                    raise
    _until(
        lambda: [v["VolumeId"] for v in ec2.describe_volumes(Filters=filters)["Volumes"]
                 if v["State"] != "deleted"],
        lambda left: not left,
        300,
        "every tagged volume deleted",
    )


def _volume_state(ec2, volume_id: str):
    """The volume's state, or None once (or while) DescribeVolumes does not know the id."""
    try:
        return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return None
        raise


def _task(ec2, task_id: str) -> dict:
    return ec2.describe_replace_root_volume_tasks(
        ReplaceRootVolumeTaskIds=[task_id]
    )["ReplaceRootVolumeTasks"][0]


def _launch(ctx, ec2, name: str, subnet: str, root_key: str) -> tuple[str, str, str]:
    """A running instance whose gp2 root volume is encrypted under ``root_key``."""
    image = _amazon_linux_image(ec2)
    root_dev = image["RootDeviceName"]
    tag = [{"Key": "sim2real", "Value": name}]
    launched = ec2.run_instances(
        ImageId=image["ImageId"],
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        BlockDeviceMappings=[{
            "DeviceName": root_dev,
            "Ebs": {"VolumeSize": 8, "VolumeType": "gp2", "Encrypted": True,
                    "KmsKeyId": root_key, "DeleteOnTermination": True},
        }],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag},
            {"ResourceType": "volume", "Tags": tag},
        ],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id shape: {instance_id!r}"
    instance = _until(
        lambda: _describe_instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] in ("running", "terminated", "stopped"),
        600,
        "the instance leaving pending",
    )
    assert instance["State"]["Name"] == "running", (
        f"the instance ended {instance['State']!r}, reason {instance.get('StateReason')!r}"
    )
    root = [m for m in instance["BlockDeviceMappings"] if m["DeviceName"] == root_dev]
    assert len(root) == 1, f"the instance reports mappings {instance['BlockDeviceMappings']!r}"
    root_volume = root[0]["Ebs"]["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", root_volume), f"root volume id shape: {root_volume!r}"
    return instance_id, root_dev, root_volume


def _volume_from_root(ctx, ec2, name: str, root_volume: str, zone: str, **spec) -> str:
    """A volume restored from a snapshot of the root volume, created with ``spec``."""
    tag = [{"Key": "sim2real", "Value": name}]
    snap = ec2.create_snapshot(
        VolumeId=root_volume,
        Description=f"sim2real {name}",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"snapshot id shape: {snap!r}"
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    done = _until(
        lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0],
        lambda s: s["State"] in ("completed", "error"),
        max(60.0, min(900.0, left - 400.0)),
        "the root snapshot completing",
    )
    assert done["State"] == "completed", f"the root snapshot ended {done['State']!r}"
    vol = ec2.create_volume(
        SnapshotId=snap,
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
        **spec,
    )["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"restored volume id shape: {vol!r}"
    _until(
        lambda: _volume_state(ec2, vol),
        lambda s: s in ("available", "error"),
        300,
        "the prepared volume available",
    )
    return vol


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replacing a root volume with a prepared volume keeps that volume's own size, type and KMS key,
    and the original root's delete-on-termination setting does not carry over to the replacement.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-xsvc-rrvk-")

    root_key = _make_key(ctx, kms, name)
    spare_key = _make_key(ctx, kms, name)
    subnet = _subnet(ctx, ec2, name)
    zone = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]["AvailabilityZone"]
    # Registered before the launch so LIFO deletes the volumes once the instance is gone.
    ctx.on_cleanup(lambda: _volumes_gone(ec2, name))

    instance_id, root_dev, original = _launch(ctx, ec2, name, subnet, root_key)
    before = ec2.describe_volumes(VolumeIds=[original])["Volumes"][0]
    assert (before["Size"], before["VolumeType"], before.get("KmsKeyId")) == (8, "gp2", root_key), (
        f"the launched root volume is {before['Size']} GiB {before['VolumeType']!r} "
        f"under {before.get('KmsKeyId')!r}"
    )

    prepared = _volume_from_root(
        ctx, ec2, name, original, zone,
        Size=10, VolumeType="gp3", Iops=3100, Throughput=130,
        Encrypted=True, KmsKeyId=spare_key,
    )
    task = ec2.create_replace_root_volume_task(
        InstanceId=instance_id,
        VolumeId=prepared,
        DeleteReplacedRootVolume=True,
        TagSpecifications=[{"ResourceType": "replace-root-volume-task",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["ReplaceRootVolumeTask"]
    task_id = task["ReplaceRootVolumeTaskId"]
    assert re.fullmatch(r"replacevol-[0-9a-f]{17}", task_id), f"task id shape: {task_id!r}"
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    final = _until(
        lambda: _task(ec2, task_id),
        lambda t: t["TaskState"] in ("succeeded", "failed", "failed-detached"),
        max(60.0, min(900.0, left - 300.0)),
        "the replacement task finishing",
    )
    assert final["TaskState"] == "succeeded", f"the replacement task ended {final['TaskState']!r}"

    instance = _describe_instance(ec2, instance_id)
    root = [m for m in instance["BlockDeviceMappings"] if m["DeviceName"] == root_dev]
    assert [m["Ebs"]["VolumeId"] for m in root] == [prepared], (
        f"the instance root mapping is {root!r}; expected the prepared volume"
    )
    assert root[0]["Ebs"]["DeleteOnTermination"] is False, (
        "the original root volume was delete-on-termination, and the replacement reports "
        f"DeleteOnTermination={root[0]['Ebs']['DeleteOnTermination']!r}"
    )

    now = ec2.describe_volumes(VolumeIds=[prepared])["Volumes"][0]
    got = (now["Size"], now["VolumeType"], now.get("Iops"), now.get("Throughput"),
           now["Encrypted"], now.get("KmsKeyId"))
    assert got == (10, "gp3", 3100, 130, True, spare_key), (
        f"the replacement root volume reads {got!r}; expected its prepared attributes "
        f"(10, 'gp3', 3100, 130, True, {spare_key!r})"
    )
    attached = [a["InstanceId"] for a in now["Attachments"] if a["State"] == "attached"]
    assert attached == [instance_id], f"the replacement volume is attached to {attached!r}"

    gone = _until(lambda: _volume_state(ec2, original), lambda s: s in (None, "deleted"), 300,
                  "the replaced root volume deleted")
    assert gone in (None, "deleted"), f"the replaced root volume is still {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
