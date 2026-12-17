"""image-imds-support-v2-sets-required-tokens-on-later-launches."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-imds-support-v2-sets-required-tokens-on-later-launches"
GROUP = "image-attributes"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s=600):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _read(read, *not_found):
    """The read's value; None while it answers one of the new resource's not-found codes."""
    def run_read():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return None
            raise

    return run_read


def _shaped(value, pattern, what):
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} {value!r} is not {pattern}"
    return value


def _zone_for(ec2, instance_type):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type!r}"
    return zones[0]


def _visible(ec2, instance_id):
    """The instance record; None while a new id is not yet visible to reads."""
    try:
        found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
                 for i in r["Instances"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    assert len(found) == 1, f"DescribeInstances for one id returned {len(found)} instances"
    return found[0]


def _instance(ec2, instance_id):
    return _until(lambda: _visible(ec2, instance_id), lambda i: i is not None, "instance visible")


def _terminate(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(lambda: _instance(ec2, instance_id)["State"]["Name"], lambda s: s == "terminated",
           f"instance {instance_id} terminated")


def _delete_snapshot(ec2, snapshot_id):
    """Delete the snapshot once no registered image still references it."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))


def _image_imds(ec2, image_id):
    return ec2.describe_image_attribute(ImageId=image_id, Attribute="imdsSupport").get(
        "ImdsSupport", {}
    ).get("Value")


def _listed_imds(ec2, image_id):
    return ec2.describe_images(ImageIds=[image_id])["Images"][0].get("ImdsSupport")


def _account_defaults(ec2):
    """Account-level HttpTokens and hop limit, None where the account sets no preference."""
    level = ec2.get_instance_metadata_defaults().get("AccountLevel", {})
    return level.get("HttpTokens"), level.get("HttpPutResponseHopLimit")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Setting an AMI's imdsSupport to v2.0 makes instances launched from it afterwards default to
    HttpTokens required and a hop limit of 2, while one launched before keeps optional tokens; an
    account-level instance metadata default, read first, takes precedence over both.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-amiimds-")

    def tagged(*kinds):
        return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": label},
                                             {"Key": "Name", "Value": label}]} for k in kinds]

    tokens_default, hops_default = _account_defaults(ec2)
    zone = _zone_for(ec2, _TYPE)
    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "CreateVpc VpcId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=zone, TagSpecifications=tagged("subnet"),
    )["Subnet"]["SubnetId"]
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "CreateSubnet SubnetId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", TagSpecifications=tagged("volume"),
    )["VolumeId"]
    _shaped(volume_id, r"vol-[0-9a-f]{8,17}", "CreateVolume VolumeId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    _until(_read(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
                 "InvalidVolume.NotFound"),
           lambda s: s == "available", "volume available")

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, Description=label, TagSpecifications=tagged("snapshot"),
    )["SnapshotId"]
    _shaped(snapshot_id, r"snap-[0-9a-f]{8,17}", "CreateSnapshot SnapshotId")
    ctx.on_cleanup(lambda s=snapshot_id: _delete_snapshot(ec2, s))
    _until(_read(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
                 "InvalidSnapshot.NotFound"),
           lambda s: s == "completed", "snapshot completed")

    image_id = ec2.register_image(
        Name=label, Description=label, Architecture="x86_64", VirtualizationType="hvm",
        EnaSupport=True, RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {
            "SnapshotId": snapshot_id, "VolumeType": "gp3", "DeleteOnTermination": True}}],
        TagSpecifications=tagged("image"),
    )["ImageId"]
    _shaped(image_id, r"ami-[0-9a-f]{8,17}", "RegisterImage ImageId")
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    _until(_read(lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
                 "InvalidAMIID.NotFound"),
           lambda s: s == "available", "image available")
    before = _image_imds(ec2, image_id)
    assert before is None, f"a newly registered image reports imdsSupport {before!r}, expected none"

    def launch():
        instance_id = ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
            TagSpecifications=tagged("instance", "volume"),
        )["Instances"][0]["InstanceId"]
        _shaped(instance_id, r"i-[0-9a-f]{8,17}", "RunInstances InstanceId")
        ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound"))
        return instance_id

    def metadata_options(instance_id):
        return _instance(ec2, instance_id)["MetadataOptions"]

    first = launch()
    opts = metadata_options(first)
    plain = (tokens_default or "optional", hops_default or 1)
    assert (opts["HttpTokens"], opts["HttpPutResponseHopLimit"]) == plain, (
        f"an instance from an image without imdsSupport has metadata options {opts!r}, "
        f"expected HttpTokens and hop limit {plain!r}"
    )
    _terminate(ec2, first)

    ec2.modify_image_attribute(ImageId=image_id, ImdsSupport={"Value": "v2.0"})
    _until(lambda: _image_imds(ec2, image_id), lambda v: v == "v2.0",
           "DescribeImageAttribute imdsSupport v2.0", budget_s=120)
    _until(lambda: _listed_imds(ec2, image_id), lambda v: v == "v2.0",
           "DescribeImages ImdsSupport v2.0", budget_s=120)

    second = launch()
    opts = metadata_options(second)
    v2 = (tokens_default or "required", hops_default or 2)
    assert (opts["HttpTokens"], opts["HttpPutResponseHopLimit"]) == v2, (
        f"an instance from an image with imdsSupport v2.0 has metadata options {opts!r}, "
        f"expected HttpTokens and hop limit {v2!r}"
    )
    assert metadata_options(first)["HttpTokens"] == plain[0], (
        f"the instance launched before the change no longer reads HttpTokens {plain[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
