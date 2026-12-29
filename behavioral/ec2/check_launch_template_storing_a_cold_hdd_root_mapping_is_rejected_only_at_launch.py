"""launch-template-storing-a-cold-hdd-root-mapping-is-rejected-only-at-launch."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-storing-a-cold-hdd-root-mapping-is-rejected-only-at-launch"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_TYPE = "t4g.nano"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
# sc1 volumes start at 125 GiB.
_HDD = {"VolumeType": "sc1", "VolumeSize": 125, "DeleteOnTermination": True}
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


def _delete_template(ec2, template_id: str) -> None:
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


def _stored_version(ec2, template_id: str, number: str) -> list:
    """The template's ``number`` version, polled until a read returns it."""
    for attempt in range(10):
        try:
            versions = ec2.describe_launch_template_versions(
                LaunchTemplateId=template_id, Versions=[number]
            )["LaunchTemplateVersions"]
        except ClientError as exc:
            # A template created a moment ago may not be visible to every reader yet.
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
                raise
            versions = []
        if versions:
            return versions
        time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError(f"version {number} of the new template never read back")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template stores an sc1 volume at the image's root device unvalidated; RunInstances
    validation under DryRun refuses a launch from that version BootForVolumeTypeUnsupported, while a
    dry run from its gp3 version would succeed.
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    images = ec2.describe_images(ImageIds=[ami])["Images"]
    assert len(images) == 1, f"the public AL2023 arm64 image resolved to {len(images)} image(s)"
    root = images[0]["RootDeviceName"]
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

    name = ctx.unique_name("sim2real-lthdd-")
    base = {"ImageId": ami, "InstanceType": _TYPE}
    created = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            **base,
            "BlockDeviceMappings": [{"DeviceName": root, "Ebs": {"VolumeType": "gp3"}}],
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]
    template_id = created["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _delete_template(ec2, template_id))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        f"CreateLaunchTemplate returned id {template_id!r}"
    )

    answer = ec2.create_launch_template_version(
        LaunchTemplateId=template_id,
        LaunchTemplateData={**base, "BlockDeviceMappings": [{"DeviceName": root, "Ebs": _HDD}]},
    )
    number = answer["LaunchTemplateVersion"]["VersionNumber"]
    assert number == 2, f"the sc1 version was numbered {number!r}"
    warning = answer.get("Warning")
    assert warning is None, f"the sc1 version was stored with a warning: {warning!r}"

    stored = _stored_version(ec2, template_id, "2")
    mappings = [m for v in stored for m in v["LaunchTemplateData"].get("BlockDeviceMappings", [])]
    assert [(m["DeviceName"], m["Ebs"].get("VolumeType")) for m in mappings] == [(root, "sc1")], (
        f"version 2 stored mappings {mappings!r}"
    )

    def launch(ver: str):
        return lambda: ec2.run_instances(
            DryRun=True,
            MinCount=1,
            MaxCount=1,
            SubnetId=net.subnets[zones[0]],
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": ver},
        )

    control = _error(launch("1"))
    assert control == ("DryRunOperation", _DRY_RUN_MESSAGE), f"a launch from version 1 answered {control!r}"

    refused = _error(launch("2"))
    expected = (
        f"The {_HDD['VolumeType']} volume type cannot be used for boot volumes. Please use a "
        f"supported boot volume type: {','.join(_BOOT_TYPES)}."
    )
    assert refused == ("BootForVolumeTypeUnsupported", expected), (
        f"a launch from version 2 answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
