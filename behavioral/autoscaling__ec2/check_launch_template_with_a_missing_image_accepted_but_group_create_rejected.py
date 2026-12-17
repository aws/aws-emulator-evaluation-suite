"""launch-template-with-a-missing-image-accepted-but-group-create-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-with-a-missing-image-accepted-but-group-create-rejected"
GROUP = "launch-template-validation"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_GOOD_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_MISSING_IMAGE = "ami-12345678"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _zone(ec2) -> str:
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    ):
        offered.update(o["Location"] for o in page["InstanceTypeOfferings"])
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _drop_group(asg, name: str) -> None:
    """Force-delete the group if it exists, then wait until it no longer describes."""
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 600
    while _groups(asg, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still describes 600 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EC2 stores a launch template naming an image that does not exist, but Auto Scaling refuses a
    group create or update on that version with ValidationError, while a version naming a real
    image is accepted.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ts-as-launch-template.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    tag = [{"Key": "sim2real", "Value": "xsvc-lt-validation"}]

    missing = _refusal(lambda: ec2.describe_images(ImageIds=[_MISSING_IMAGE]))
    assert missing[0] == "InvalidAMIID.NotFound", (
        f"the image this check names must not exist; describe_images answered {missing!r}")

    vpc = ec2.create_vpc(
        CidrBlock="10.47.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned id {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.47.1.0/24", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), f"CreateSubnet returned id {subnet!r}"

    template = ctx.unique_name("sim2real-xsvc-lt-")
    created = ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": _MISSING_IMAGE, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]
    template_id = created["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]+", template_id), (
        f"CreateLaunchTemplate returned id {template_id!r}")
    stored = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["1"]
    )["LaunchTemplateVersions"]
    assert [v["LaunchTemplateData"].get("ImageId") for v in stored] == [_MISSING_IMAGE], (
        f"EC2 did not store version 1 with the missing image: {stored!r}")

    group = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _drop_group(asg, group))

    def create(version: str):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
            VPCZoneIdentifier=subnet,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": version},
            Tags=[{"Key": "sim2real", "Value": "xsvc-lt-validation", "PropagateAtLaunch": True}],
        )

    expected = (
        "ValidationError",
        f"You must use a valid fully-formed launch template. The image id '[{_MISSING_IMAGE}]' "
        "does not exist",
    )
    refused = _refusal(lambda: create("1"))
    assert refused == expected, f"a group on the missing-image version was answered {refused!r}"
    assert _groups(asg, group) == [], "the refused create still left a group behind"

    ec2.create_launch_template_version(
        LaunchTemplateId=template_id, SourceVersion="1",
        LaunchTemplateData={"ImageId": _GOOD_IMAGE},
    )
    create("2")
    live = _groups(asg, group)
    assert [g["LaunchTemplate"]["Version"] for g in live] == ["2"], (
        f"the group on the real-image version describes as {live!r}")

    again = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "1"},
    ))
    assert again == expected, f"moving the group to the missing-image version was answered {again!r}"
    after = _groups(asg, group)
    assert [g["LaunchTemplate"]["Version"] for g in after] == ["2"], (
        f"the refused update changed the group's template version: {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
