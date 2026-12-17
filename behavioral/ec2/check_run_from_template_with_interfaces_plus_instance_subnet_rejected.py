"""run-from-template-with-interfaces-plus-instance-subnet-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-from-template-with-interfaces-plus-instance-subnet-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the launch request to be refused, but it returned {result!r}")


def _amazon_linux_image_id(ec2) -> str:
    """The newest available Amazon Linux 2023 x86_64 image Amazon publishes."""
    images = []
    for page in ec2.get_paginator("describe_images").paginate(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    ):
        images.extend(page["Images"])
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda image: image["CreationDate"])["ImageId"]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch from a template that defines network interfaces is refused when the request adds an
    instance-level subnet: the merged request names the network twice, and no instance is launched.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/launch-instances-from-launch-template.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-ltnic-")
    subnet_id = _launch_subnet(ctx, ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=marker,
        LaunchTemplateData={
            "ImageId": _amazon_linux_image_id(ec2),
            "InstanceType": INSTANCE_TYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet_id}],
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

    def launch(dry_run=True, **extra):
        return ec2.run_instances(
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
            MinCount=1,
            MaxCount=1,
            DryRun=dry_run,
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": marker}]}
            ],
            **extra,
        )

    # Positive control: the template's own interface alone makes a launch AWS would accept.
    code, message = _refusal(launch)
    assert code == "DryRunOperation", f"the template-only launch should pass its dry run, got {code!r}"
    assert message == "Request would have succeeded, but DryRun flag is set.", (
        f"unexpected dry-run message {message!r}"
    )

    def real_launch_with_subnet():
        reservation = launch(dry_run=False, SubnetId=subnet_id)
        ids = [i["InstanceId"] for i in reservation["Instances"]]
        ctx.on_cleanup(
            _teardown(
                lambda: ec2.terminate_instances(InstanceIds=ids),
                "InvalidInstanceID.NotFound",
            )
        )
        return reservation

    # The one break: the same subnet, named again at instance level, in a real launch.
    code, message = _refusal(real_launch_with_subnet)
    assert code == "InvalidParameterCombination", (
        f"an instance-level subnet beside the template's interfaces should be refused, got {code!r}"
    )
    expected = "Network interfaces and an instance-level subnet ID may not be specified on the same request"
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    launched = []
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    ):
        for reservation in page["Reservations"]:
            launched.extend(i["InstanceId"] for i in reservation["Instances"])
    assert launched == [], f"the refused launch should create no instance; found {len(launched)}"

    # Restored: the identical request without the instance-level subnet passes again.
    code, _ = _refusal(launch)
    assert code == "DryRunOperation", f"the restored launch should pass its dry run, got {code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
