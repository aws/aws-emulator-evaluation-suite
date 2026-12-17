"""replace-root-volume-keeps-original-detached-when-not-deleting."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-keeps-original-detached-when-not-deleting"
GROUP = "replace-root-volume"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _newest_image(ec2, arch):
    """The newest Amazon-owned AL2023 standard image for ``arch``."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-*-{arch}"]},
        {"Name": "architecture", "Values": [arch]},
        {"Name": "state", "Values": ["available"]},
        {"Name": "root-device-type", "Values": ["ebs"]},
    ])["Images"]
    assert images, f"no available Amazon-owned AL2023 {arch} image was found"
    return max(images, key=lambda i: i["CreationDate"])


def _usable_zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _wait(read, done, what, budget_s=600.0):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming ``what``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last saw {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _state(ec2, instance_id):
    """The instance's state name; None while a new id is not yet visible to reads."""
    try:
        return _instance(ec2, instance_id)["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _root_volume(inst):
    for mapping in inst.get("BlockDeviceMappings", []):
        if mapping["DeviceName"] == inst["RootDeviceName"]:
            return mapping["Ebs"]["VolumeId"]
    return None


def _tasks(ec2, instance_id):
    return ec2.describe_replace_root_volume_tasks(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}])["ReplaceRootVolumeTasks"]


def _settle_then_terminate(ec2, instance_id, extra_volumes=()):
    """Let every replacement task finish (an instance with none is settled), terminate it, then delete
    leftover volumes."""
    _wait(lambda: _tasks(ec2, instance_id),
          lambda ts: not ts or all(t["TaskState"] in ("succeeded", "failed", "failed-detached") for t in ts),
          "replacement tasks finished", budget_s=420.0)
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait(lambda: _state(ec2, instance_id), lambda st: st == "terminated",
          "the instance terminated")
    for vol in extra_volumes:
        _teardown(lambda vol=vol: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound")()


def _network(ctx, ec2, name):
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                                {"Key": "sim2real", "Value": name}]}]
    vpc = ec2.create_vpc(CidrBlock="10.92.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.92.4.0/24", AvailabilityZone=_usable_zone(ec2),
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet, spec


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A root volume replacement to launch state with DeleteReplacedRootVolume false attaches a new
    root volume and keeps the original as a detached, available volume of the same size and zone.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-rrv-keep-")
    subnet, spec = _network(ctx, ec2, name)
    image = _newest_image(ec2, "x86_64")

    instance_id = ec2.run_instances(
        ImageId=image["ImageId"], InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=spec("instance") + spec("volume"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _settle_then_terminate(ec2, instance_id))
    _wait(lambda: _state(ec2, instance_id), lambda st: st == "running",
          "the instance running")
    original = _root_volume(_instance(ec2, instance_id))
    assert original and original.startswith("vol-"), f"the running instance's root volume was {original!r}"
    before = ec2.describe_volumes(VolumeIds=[original])["Volumes"][0]

    task = ec2.create_replace_root_volume_task(
        InstanceId=instance_id, DeleteReplacedRootVolume=False,
        TagSpecifications=[{"ResourceType": "replace-root-volume-task",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["ReplaceRootVolumeTask"]
    ctx.on_cleanup(lambda vol=original: _settle_then_terminate(ec2, instance_id, [vol]))
    task_id = task["ReplaceRootVolumeTaskId"]
    assert task["DeleteReplacedRootVolume"] is False, (
        f"the task records DeleteReplacedRootVolume={task.get('DeleteReplacedRootVolume')!r}")
    final = _wait(
        lambda: ec2.describe_replace_root_volume_tasks(ReplaceRootVolumeTaskIds=[task_id])
        ["ReplaceRootVolumeTasks"][0],
        lambda t: t["TaskState"] in ("succeeded", "failed", "failed-detached"), "a terminal task state")
    assert final["TaskState"] == "succeeded", f"the replacement ended {final['TaskState']!r}"

    inst = _instance(ec2, instance_id)
    replacement = _root_volume(inst)
    ctx.on_cleanup(lambda vol=replacement: _settle_then_terminate(ec2, instance_id, [vol]))
    assert inst["State"]["Name"] == "running", f"after the swap the instance is {inst['State']['Name']!r}"
    assert replacement and replacement != original, (
        f"the root volume is {replacement!r}, which is not a new volume in place of the original")

    kept = _wait(lambda: ec2.describe_volumes(VolumeIds=[original])["Volumes"][0],
                 lambda v: v["State"] == "available", "the original volume available")
    assert kept["Attachments"] == [], f"the kept original still lists attachments {kept['Attachments']!r}"
    assert (kept["Size"], kept["AvailabilityZone"]) == (before["Size"], before["AvailabilityZone"]), (
        f"the kept original changed from {(before['Size'], before['AvailabilityZone'])!r} "
        f"to {(kept['Size'], kept['AvailabilityZone'])!r}")
    new = ec2.describe_volumes(VolumeIds=[replacement])["Volumes"][0]
    assert [(a["InstanceId"] == instance_id, a["Device"]) for a in new["Attachments"]] == [
        (True, inst["RootDeviceName"])], f"the new root volume's attachments are {new['Attachments']!r}"
    assert new["Size"] == before["Size"], (
        f"the launch-state replacement is {new['Size']!r} GiB, the original was {before['Size']!r} GiB")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
