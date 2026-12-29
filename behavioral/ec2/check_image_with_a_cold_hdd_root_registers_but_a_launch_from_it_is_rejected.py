"""image-with-a-cold-hdd-root-registers-but-a-launch-from-it-is-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-with-a-cold-hdd-root-registers-but-a-launch-from-it-is-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"
_TYPE = "t3.micro"
# sc1 volumes start at 125 GiB.
_HDD_GIB = 125
# The boot-capable volume types, in the order the refusal lists them.
_BOOT_TYPES = ("standard", "io1", "gp2", "io2", "gp3", "gp3a", "io2a")
_DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _quiet(undo, not_found: str):
    """A cleanup running ``undo()`` that treats only ``not_found`` as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterImage stores an sc1 root mapping and the image becomes available, but RunInstances
    validation under DryRun refuses a launch from it BootForVolumeTypeUnsupported unless the launch
    overrides the root volume type.
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [az for az in net.availability_zones if az in offered]
    assert zones, f"no zone of the network {net.availability_zones!r} offers {_TYPE}"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    volume_id = ec2.create_volume(
        AvailabilityZone=zones[0],
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )["VolumeId"]
    ctx.on_cleanup(_quiet(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"CreateVolume returned id {volume_id!r}"
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id,
        Description=ctx.unique_name("sim2real-amihdd-"),
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )["SnapshotId"]
    ctx.on_cleanup(
        _quiet(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id), "InvalidSnapshot.NotFound")
    )
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), (
        f"CreateSnapshot returned id {snapshot_id!r}"
    )
    ec2.get_waiter("snapshot_completed").wait(
        SnapshotIds=[snapshot_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    image_id = ec2.register_image(
        Name=ctx.unique_name("sim2real-amihdd-"),
        Architecture="x86_64",
        RootDeviceName=_ROOT,
        VirtualizationType="hvm",
        EnaSupport=True,
        BlockDeviceMappings=[
            {
                "DeviceName": _ROOT,
                "Ebs": {"SnapshotId": snapshot_id, "VolumeType": "sc1", "VolumeSize": _HDD_GIB},
            }
        ],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_quiet(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned id {image_id!r}"
    ec2.get_waiter("image_available").wait(
        ImageIds=[image_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    image = ec2.describe_images(ImageIds=[image_id])["Images"][0]
    stored = [
        (m["DeviceName"], m["Ebs"].get("VolumeType"), m["Ebs"].get("VolumeSize"))
        for m in image["BlockDeviceMappings"]
    ]
    assert stored == [(_ROOT, "sc1", _HDD_GIB)], f"the image stored root mappings {stored!r}"

    def launch(**extra):
        return lambda: ec2.run_instances(
            DryRun=True,
            ImageId=image_id,
            InstanceType=_TYPE,
            MinCount=1,
            MaxCount=1,
            SubnetId=net.subnets[zones[0]],
            **extra,
        )

    override = [{"DeviceName": _ROOT, "Ebs": {"VolumeType": "gp3", "VolumeSize": 8}}]
    control = _error(launch(BlockDeviceMappings=override))
    assert control == ("DryRunOperation", _DRY_RUN_MESSAGE), (
        f"a launch overriding the root to gp3 answered {control!r}"
    )

    refused = _error(launch())
    expected = (
        "The sc1 volume type cannot be used for boot volumes. Please use a "
        f"supported boot volume type: {','.join(_BOOT_TYPES)}."
    )
    assert refused == ("BootForVolumeTypeUnsupported", expected), (
        f"a launch from the image as registered answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
