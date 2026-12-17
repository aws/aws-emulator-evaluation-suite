"""replace-image-instance-type-specification-drops-unrestated-types-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-image-instance-type-specification-drops-unrestated-types-rejected"
GROUP = "ami-compatibility"
SERVICES = ["ec2"]

_FIRST = "t3.micro"
_SECOND = "t3.small"
_BLOCKED = "t3.nano"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until(read, done, what: str, budget_s: float = 300.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never happened; last read {value!r}")
        time.sleep(2)


def _spec(ec2, image_id: str) -> tuple[list[str], list[str]]:
    spec = ec2.describe_images(ImageIds=[image_id])["Images"][0].get(
        "InstanceTypeSpecification"
    ) or {}
    return (
        sorted(e["InstanceType"] for e in spec.get("SupportedInstanceTypes") or []),
        sorted(e["InstanceType"] for e in spec.get("UnsupportedInstanceTypes") or []),
    )


def _dry_launch(ec2, image_id: str, subnet: str, instance_type: str) -> tuple[str, str]:
    return _refusal(lambda: ec2.run_instances(
        ImageId=image_id, InstanceType=instance_type, MinCount=1, MaxCount=1,
        SubnetId=subnet, DryRun=True,
    ))


def _zone(ec2, subnets: dict[str, str]) -> str:
    """The first network zone that offers both supported types, so a dry launch can pass."""
    usable = set(subnets)
    for instance_type in (_FIRST, _SECOND):
        usable &= {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [instance_type]}],
            )["InstanceTypeOfferings"]
        }
    assert usable, f"no network zone offers {_FIRST} and {_SECOND}; zones {sorted(subnets)!r}"
    return sorted(usable)[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ReplaceImageInstanceTypeSpecification replaces the whole specification: a type the new
    request leaves out is no longer supported, and RunInstances then refuses it for the AMI.
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    zone = _zone(ec2, net.subnets)
    subnet = net.subnets[zone]
    name = ctx.unique_name("sim2real-itspec-")
    tag = [{"Key": "sim2real", "Value": name}]

    volume = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume), f"CreateVolume returned id {volume!r}"
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_volume(VolumeId=volume), "InvalidVolume.NotFound")
    )
    _until(lambda: ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]["State"],
           lambda s: s == "available", "the volume becoming available")

    snapshot = ec2.create_snapshot(
        VolumeId=volume, Description=name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot), (
        f"CreateSnapshot returned id {snapshot!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot), "InvalidSnapshot.NotFound")
    )
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot])["Snapshots"][0]["State"],
           lambda s: s == "completed", "the snapshot completing", 600)

    image = ec2.register_image(
        Name=name, Architecture="x86_64", VirtualizationType="hvm", EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snapshot, "DeleteOnTermination": True}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"RegisterImage returned id {image!r}"
    ctx.on_cleanup(
        _teardown(lambda: ec2.deregister_image(ImageId=image), "InvalidAMIID.NotFound",
                  "InvalidAMIID.Unavailable")
    )
    _until(lambda: ec2.describe_images(ImageIds=[image])["Images"][0]["State"],
           lambda s: s == "available", "the image becoming available")

    first = ec2.replace_image_instance_type_specification(
        ImageId=image,
        InstanceTypeSpecification={"SupportedInstanceTypes": [_FIRST, _SECOND],
                                   "UnsupportedInstanceTypes": [_BLOCKED]},
    )
    assert first["ReturnValue"] is True, f"the first specification answered {first!r}"
    seen = _until(lambda: _spec(ec2, image),
                  lambda s: s == (sorted([_FIRST, _SECOND]), [_BLOCKED]),
                  "the first specification reading back")
    assert seen == (sorted([_FIRST, _SECOND]), [_BLOCKED]), f"first specification read {seen!r}"

    # Positive control: a type the specification supports passes the dry-run launch.
    allowed = _dry_launch(ec2, image, subnet, _FIRST)
    assert allowed[0] == "DryRunOperation", f"a dry launch as {_FIRST} answered {allowed!r}"

    # The replacement restates only the second type; nothing is merged from the first request.
    second = ec2.replace_image_instance_type_specification(
        ImageId=image, InstanceTypeSpecification={"SupportedInstanceTypes": [_SECOND]},
    )
    assert second["ReturnValue"] is True, f"the replacement answered {second!r}"
    seen = _until(lambda: _spec(ec2, image), lambda s: s == ([_SECOND], []),
                  "the replacement reading back")
    assert seen == ([_SECOND], []), f"after the replacement the specification read {seen!r}"

    refused = _dry_launch(ec2, image, subnet, _FIRST)
    assert refused == (
        "InvalidParameterCombination",
        "This AMI does not support the specified instance type. Check DescribeImages for"
        " InstanceTypeSpecification, and try again.",
    ), (
        f"a dry launch as the dropped type {_FIRST} answered {refused!r}"
    )
    kept = _dry_launch(ec2, image, subnet, _SECOND)
    assert kept[0] == "DryRunOperation", f"a dry launch as the kept type {_SECOND} answered {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
