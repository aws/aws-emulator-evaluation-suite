"""run-from-template-merges-tag-and-block-device-overrides-by-key."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-from-template-merges-tag-and-block-device-overrides-by-key"
GROUP = "launch-templates"
SERVICES = ["ec2"]

INSTANCE_TYPE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _amazon_linux_image(ec2) -> dict:
    """The newest available Amazon Linux 2023 x86_64 image Amazon publishes."""
    images = []
    for page in ec2.get_paginator("describe_images").paginate(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    ):
        images.extend(page["Images"])
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda image: image["CreationDate"])


def _launch_subnet(ctx, ec2) -> str:
    """A subnet of the run's network in an available zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    subnets = ctx.network().subnets
    usable = sorted(zone for zone in subnets if zone in offered and zone in available)
    assert usable, f"no zone of the run's network offers {INSTANCE_TYPE!r}: {sorted(subnets)!r}"
    return subnets[usable[0]]


def _gp3(device: str, size: int) -> dict:
    return {
        "DeviceName": device,
        "Ebs": {"VolumeSize": size, "VolumeType": "gp3", "DeleteOnTermination": True},
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch from a template merges nested overrides into the template's structures: instance tags
    merge by key with the launch's value winning, and block devices merge by device name with the
    launch's mapping replacing the template's for the same device.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/launch-instances-from-launch-template.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-ltmerge-")
    image = _amazon_linux_image(ec2)
    subnet_id = _launch_subnet(ctx, ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=marker,
        LaunchTemplateData={
            "ImageId": image["ImageId"],
            "InstanceType": INSTANCE_TYPE,
            "BlockDeviceMappings": [_gp3("/dev/sdf", 1), _gp3("/dev/sdg", 1)],
            "TagSpecifications": [
                {
                    "ResourceType": "instance",
                    "Tags": [
                        {"Key": "sim2real", "Value": marker},
                        {"Key": "Tier", "Value": "from-template"},
                        {"Key": "Owner", "Value": "template-owner"},
                    ],
                }
            ],
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": marker}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"the launch template id should be lt- and 17 hex digits; got {len(template_id)} characters"
    )

    instance = ec2.run_instances(
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        SubnetId=subnet_id,
        MinCount=1,
        MaxCount=1,
        BlockDeviceMappings=[_gp3("/dev/sdg", 2), _gp3("/dev/sdh", 1)],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "sim2real", "Value": marker},
                    {"Key": "Owner", "Value": "launch-owner"},
                    {"Key": "Stage", "Value": "from-launch"},
                ],
            }
        ],
    )["Instances"][0]
    instance_id = instance["InstanceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
            "InvalidInstanceID.NotFound",
        )
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"the instance id should be i- and 8 to 17 hex digits; got {len(instance_id)} characters"
    )
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    described = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    all_tags = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    user_tags = {k: v for k, v in all_tags.items() if not k.startswith("aws:")}
    expected_tags = {
        "sim2real": marker,
        "Tier": "from-template",
        "Owner": "launch-owner",
        "Stage": "from-launch",
    }
    assert user_tags == expected_tags, (
        f"instance tags should merge by key with the launch winning; expected {expected_tags!r}, "
        f"got {user_tags!r}"
    )
    assert all_tags.get("aws:ec2launchtemplate:id") == template_id, (
        f"the instance should name its launch template; tags were {sorted(all_tags)!r}"
    )

    root = image["RootDeviceName"]
    by_device = {
        m["DeviceName"]: m["Ebs"]["VolumeId"] for m in described.get("BlockDeviceMappings", [])
    }
    assert sorted(by_device) == sorted([root, "/dev/sdf", "/dev/sdg", "/dev/sdh"]), (
        f"block devices should be the template's merged with the launch's by device name; "
        f"got {sorted(by_device)!r}"
    )
    for device, volume_id in by_device.items():
        assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), (
            f"the volume on {device} should have an id of vol- and 8 to 17 hex digits; "
            f"got {len(volume_id)} characters"
        )

    volumes = ec2.describe_volumes(VolumeIds=[by_device[d] for d in ("/dev/sdf", "/dev/sdg", "/dev/sdh")])
    sizes = {}
    for volume in volumes["Volumes"]:
        attachment = [a for a in volume["Attachments"] if a["InstanceId"] == instance_id]
        assert len(attachment) == 1, f"volume attachments were {volume['Attachments']!r}"
        sizes[attachment[0]["Device"]] = (volume["Size"], volume["VolumeType"])
    expected_sizes = {"/dev/sdf": (1, "gp3"), "/dev/sdg": (2, "gp3"), "/dev/sdh": (1, "gp3")}
    assert sizes == expected_sizes, (
        f"the launch's /dev/sdg mapping should replace the template's and the others stay; "
        f"expected {expected_sizes!r}, got {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
