"""run-instances-without-metadata-options-takes-the-ami-imds-support-defaults."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-without-metadata-options-takes-the-ami-imds-support-defaults"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
# The AWS-published image whose root snapshot the check copies into images it registers itself.
_SOURCE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# What RegisterImage is given for each image, and the documented launch defaults that follow
# when neither the request nor the account names a metadata option.
_IMDS = {"unset": {}, "v2": {"ImdsSupport": "v2.0"}}
_EXPECTED = {
    "unset": {"HttpTokens": "optional", "HttpPutResponseHopLimit": 1, "HttpEndpoint": "enabled"},
    "v2": {"HttpTokens": "required", "HttpPutResponseHopLimit": 2, "HttpEndpoint": "enabled"},
}


def _undo(fn, *not_found):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} not reached in {budget_s} s; last {value!r}"
        time.sleep(2)


def _instance(ec2, instance_id):
    found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
             for i in r["Instances"]]
    assert len(found) == 1, f"describe of {instance_id} returned {len(found)} instances"
    return found[0]


def _cap(ctx, wanted):
    """``wanted`` seconds, floored at 5 s and kept inside the runner's remaining budget."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _drop_image(ec2, image_id):
    """Deregister ``image_id`` and then delete the snapshots its block devices named."""
    found = ec2.describe_images(ImageIds=[image_id])["Images"]
    snaps = [m["Ebs"]["SnapshotId"] for img in found for m in img.get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")]
    ec2.deregister_image(ImageId=image_id)
    for snap in snaps:
        try:
            ec2.delete_snapshot(SnapshotId=snap)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise


def _terminate_all(ec2, ids):
    """Terminate every instance first, then wait for all, so the wait is paid once."""
    if not ids:
        return
    ec2.terminate_instances(InstanceIds=list(ids))
    _until(lambda: {i["State"]["Name"] for r in ec2.describe_instances(
        InstanceIds=list(ids))["Reservations"] for i in r["Instances"]},
        lambda states: states == {"terminated"}, "instances terminated", 600.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With no MetadataOptions at launch or account level, an image registered without ImdsSupport
    gives HttpTokens optional, hop limit 1 and the endpoint enabled; one registered with v2.0
    gives required and hop limit 2."""
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-imdsdef-")

    def tagged(*kinds):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                {"Key": "Name", "Value": name}]}
                for kind in kinds]

    # Account-level defaults outrank the image, so the claim holds only where none is set.
    account = ec2.get_instance_metadata_defaults().get("AccountLevel", {})
    preset = {k: account[k] for k in _EXPECTED["unset"] if account.get(k) is not None}
    assert not preset, f"the account sets instance metadata defaults {preset!r}"

    source_id = ssm.get_parameter(Name=_SOURCE_PARAM)["Parameter"]["Value"]
    source = ec2.describe_images(ImageIds=[source_id], Owners=["amazon"])["Images"]
    assert len(source) == 1, f"the source image lookup returned {len(source)} images"
    source = source[0]

    copy_id = ec2.copy_image(Name=f"{name}-root", SourceImageId=source_id,
                             SourceRegion=ctx.region,
                             TagSpecifications=tagged("image", "snapshot"))["ImageId"]
    ctx.on_cleanup(_undo(lambda: _drop_image(ec2, copy_id), "InvalidAMIID.NotFound",
                         "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{17}", copy_id or ""), f"CopyImage answered {copy_id!r}"
    copied = _until(lambda: ec2.describe_images(ImageIds=[copy_id])["Images"],
                    lambda imgs: len(imgs) == 1 and imgs[0]["State"] in ("available", "failed"),
                    "the copied image available", _cap(ctx, 1500.0))[0]
    assert copied["State"] == "available", f"the copied image reads {copied['State']!r}"
    root = [m for m in copied["BlockDeviceMappings"]
            if m["DeviceName"] == copied["RootDeviceName"]]
    assert len(root) == 1, (
        f"the copy maps {len(root)} root devices: {copied['BlockDeviceMappings']!r}"
    )
    root_snap = root[0]["Ebs"]["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{17}", root_snap or ""), f"root snapshot {root_snap!r}"

    images = {}
    for label, imds in _IMDS.items():
        image_id = ec2.register_image(
            Name=f"{name}-{label}", Architecture=source["Architecture"],
            RootDeviceName=copied["RootDeviceName"], VirtualizationType="hvm", EnaSupport=True,
            BootMode=source.get("BootMode", "uefi-preferred"),
            BlockDeviceMappings=[{"DeviceName": copied["RootDeviceName"],
                                  "Ebs": {"SnapshotId": root_snap, "VolumeType": "gp3",
                                          "DeleteOnTermination": True}}],
            TagSpecifications=tagged("image"), **imds,
        )["ImageId"]
        ctx.on_cleanup(_undo(lambda i=image_id: ec2.deregister_image(ImageId=i),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
        assert re.fullmatch(r"ami-[0-9a-f]{17}", image_id or ""), (
            f"RegisterImage for {label} answered {image_id!r}"
        )
        images[label] = image_id
    assert len(set(images.values()) | {copy_id}) == 3, "the registered images share an ImageId"
    for label, image_id in images.items():
        image = ec2.describe_images(ImageIds=[image_id])["Images"]
        assert len(image) == 1, f"{label}: image lookup returned {len(image)} images"
        assert image[0].get("ImdsSupport") == _IMDS[label].get("ImdsSupport"), (
            f"the {label} image reads ImdsSupport {image[0].get('ImdsSupport')!r}"
        )

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)}"

    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc or ""), f"CreateVpc answered VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.42.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{17}", subnet or ""), (
        f"CreateSubnet answered SubnetId {subnet!r}"
    )

    launched = []
    ctx.on_cleanup(lambda: _terminate_all(ec2, launched))
    for label in _IMDS:
        reply = ec2.run_instances(
            ImageId=images[label], InstanceType=_TYPE, MinCount=1, MaxCount=1,
            SubnetId=subnet, TagSpecifications=tagged("instance", "volume"),
        )
        instance_id = reply["Instances"][0]["InstanceId"]
        launched.append(instance_id)
        assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id or ""), (
            f"RunInstances for {label} answered InstanceId {instance_id!r}"
        )
    assert len(set(launched)) == len(_IMDS), "the two launches answered the same InstanceId"

    for label, instance_id in zip(_IMDS, launched):
        ready = _until(lambda i=instance_id: _instance(ec2, i),
                       lambda inst: inst["State"]["Name"] == "running"
                       and inst["MetadataOptions"].get("State") == "applied",
                       f"{label} instance running with options applied", _cap(ctx, 600.0))
        assert ready["InstanceId"] == instance_id, (
            f"{label}: the describe answered a different InstanceId"
        )
        assert ready["ImageId"] == images[label], (
            f"{label}: the instance runs {ready['ImageId']!r}, not the image launched"
        )
        opts = ready["MetadataOptions"]
        seen = {k: opts.get(k) for k in _EXPECTED[label]}
        assert seen == _EXPECTED[label], (
            f"{label} image: the instance reads {seen!r}, expected {_EXPECTED[label]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
