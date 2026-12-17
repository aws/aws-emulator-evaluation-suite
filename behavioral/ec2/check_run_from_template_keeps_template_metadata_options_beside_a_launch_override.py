"""run-from-template-keeps-template-metadata-options-beside-a-launch-override."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-from-template-keeps-template-metadata-options-beside-a-launch-override"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch that sets one metadata option over a template that sets three keeps the template's
    other two: the instance reports the launch's hop limit with the template's token and tag settings.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/launch-instances-from-launch-template.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-ltimds-")
    image = _amazon_linux_image(ec2)
    subnet_id = _launch_subnet(ctx, ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=marker,
        LaunchTemplateData={
            "ImageId": image["ImageId"],
            "InstanceType": INSTANCE_TYPE,
            "MetadataOptions": {
                "HttpTokens": "required",
                "HttpPutResponseHopLimit": 2,
                "InstanceMetadataTags": "enabled",
            },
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

    instance_id = ec2.run_instances(
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        SubnetId=subnet_id,
        MinCount=1,
        MaxCount=1,
        MetadataOptions={"HttpPutResponseHopLimit": 3},
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": marker}]}
        ],
    )["Instances"][0]["InstanceId"]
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
    options = described["MetadataOptions"]
    seen = {
        "HttpTokens": options.get("HttpTokens"),
        "HttpPutResponseHopLimit": options.get("HttpPutResponseHopLimit"),
        "InstanceMetadataTags": options.get("InstanceMetadataTags"),
    }
    expected = {"HttpTokens": "required", "HttpPutResponseHopLimit": 3, "InstanceMetadataTags": "enabled"}
    assert seen == expected, (
        f"the launch's hop limit should join the template's other metadata options; "
        f"expected {expected!r}, got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
