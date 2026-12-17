"""run-instances-rejects-instance-types-the-ami-specification-excludes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-rejects-instance-types-the-ami-specification-excludes"
GROUP = "ami-instance-type-specification"
SERVICES = ["ec2"]

_EXCLUDED = (
    "InvalidParameterCombination",
    "This AMI does not support the specified instance type. "
    "Check DescribeImages for InstanceTypeSpecification, and try again.",
)
_WOULD_LAUNCH = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_TYPES = ("t3.micro", "t3.small", "t3a.small")


def _shaped(value: str, prefix: str) -> None:
    """Assert ``value`` is an EC2 id: ``<prefix>-`` followed by 8 to 17 lowercase hex digits."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"an id of shape {value[:len(prefix) + 1]!r}... is not of the {prefix}- form")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _until(read, done, what: str, budget_s: float, step_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}]


def _owned_image(ctx, ec2, name: str) -> str:
    """Register an ENA-enabled AMI from a snapshot of a fresh 1 GiB volume, torn down after."""
    zone = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    volume_id = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                                  TagSpecifications=_tag_spec("volume", name))["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id),
                             "InvalidVolume.NotFound"))
    _shaped(volume_id, "vol")
    _until(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
           lambda s: s == "available", "volume available", 180)

    snapshot_id = ec2.create_snapshot(VolumeId=volume_id,
                                      TagSpecifications=_tag_spec("snapshot", name))["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id),
                             "InvalidSnapshot.NotFound"))
    _shaped(snapshot_id, "snap")
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
           lambda s: s == "completed", "snapshot completed", 600, 3.0)

    image_id = ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName="/dev/xvda", VirtualizationType="hvm",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot_id}}],
        EnaSupport=True, TagSpecifications=_tag_spec("image", name),
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image_id),
                             "InvalidAMIID.NotFound"))
    _shaped(image_id, "ami")
    _until(lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
           lambda s: s == "available", "image available", 300)
    return image_id


def _launch_answer(ec2, image_id: str, subnet_id: str, instance_type: str,
                   name: str) -> tuple[str, str]:
    """The (code, message) a dry-run launch of one ``instance_type`` from ``image_id`` gets."""
    return _refusal(lambda: ec2.run_instances(
        ImageId=image_id, InstanceType=instance_type, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, DryRun=True, TagSpecifications=_tag_spec("instance", name)))


def _specify(ec2, image_id: str, spec: dict | None) -> None:
    kwargs = {"ImageId": image_id}
    if spec is not None:
        kwargs["InstanceTypeSpecification"] = spec
    answer = ec2.replace_image_instance_type_specification(**kwargs)
    assert answer["ReturnValue"] is True, f"the specification {spec!r} was not set: {answer!r}"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """RunInstances refuses with InvalidParameterCombination a type an AMI's instance type
    specification excludes, by name or by missing its supported wildcard, and allows the rest.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-allowed-instance-types.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-itenf-")

    offered: dict[str, set[str]] = {}
    for kind in _TYPES:
        offered[kind] = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [kind]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if all(z["ZoneName"] in offered[kind] for kind in _TYPES))
    assert zones, f"no available zone offers all of {_TYPES!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.94.0.0/16",
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.94.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")
    image_id = _owned_image(ctx, ec2, name)

    def answer(kind: str, want: tuple[str, str]) -> tuple[str, str]:
        # A specification just replaced may take a moment to reach the launch path.
        return _until(lambda: _launch_answer(ec2, image_id, subnet_id, kind, name),
                      lambda got: got == want, f"a dry-run launch of {kind} answering {want[0]}", 60)

    got = answer("t3.micro", _WOULD_LAUNCH)
    assert got == _WOULD_LAUNCH, f"t3.micro before any specification gave {got!r}"

    _specify(ec2, image_id, {"UnsupportedInstanceTypes": ["t3.micro"]})
    got = answer("t3.micro", _EXCLUDED)
    assert got == _EXCLUDED, f"t3.micro named as unsupported gave {got!r}"
    got = answer("t3.small", _WOULD_LAUNCH)
    assert got == _WOULD_LAUNCH, f"t3.small, not named as unsupported, gave {got!r}"

    _specify(ec2, image_id, {"SupportedInstanceTypes": ["t3.*"],
                             "UnsupportedInstanceTypes": ["t3.micro"]})
    want = {"SupportedInstanceTypes": [{"InstanceType": "t3.*"}],
            "UnsupportedInstanceTypes": [{"InstanceType": "t3.micro"}]}
    stored = _until(
        lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0].get("InstanceTypeSpecification"),
        lambda spec: spec == want, "the two-list specification on DescribeImages", 60)
    assert stored == want, f"DescribeImages holds the specification {stored!r}"
    got = answer("t3a.small", _EXCLUDED)
    assert got == _EXCLUDED, f"t3a.small, outside the t3.* wildcard, gave {got!r}"
    got = answer("t3.micro", _EXCLUDED)
    assert got == _EXCLUDED, f"t3.micro, matching t3.* and also unsupported, gave {got!r}"
    got = answer("t3.small", _WOULD_LAUNCH)
    assert got == _WOULD_LAUNCH, f"t3.small, matching t3.* only, gave {got!r}"

    _specify(ec2, image_id, None)
    got = answer("t3a.small", _WOULD_LAUNCH)
    assert got == _WOULD_LAUNCH, f"t3a.small after the specification was removed gave {got!r}"
    got = answer("t3.micro", _WOULD_LAUNCH)
    assert got == _WOULD_LAUNCH, f"t3.micro after the specification was removed gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
