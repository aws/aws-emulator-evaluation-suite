"""group-recreated-under-a-deleted-name-gets-a-new-arn-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-recreated-under-a-deleted-name-gets-a-new-arn-id"
GROUP = "identity"
SERVICES = ["autoscaling", "ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _gone_ok(undo, *codes):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _until_unlisted(asg, name: str) -> None:
    """Wait until DescribeAutoScalingGroups no longer returns ``name``."""
    deadline = time.monotonic() + 300
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still listed 300 s after its delete")
        time.sleep(2)


def _drop_group(asg, name: str) -> None:
    """Force-delete a group of the check's own, then wait until it is unlisted."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    _until_unlisted(asg, name)


def _arn_parts(ctx, arn: str, name: str) -> tuple[str, str]:
    """(partition, uuid) of a group ARN, after matching its whole documented form."""
    m = re.fullmatch(
        rf"arn:(aws[a-z-]*):autoscaling:{re.escape(ctx.region)}:{ctx.account}:autoScalingGroup:"
        rf"([0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}):"
        rf"autoScalingGroupName/{re.escape(name)}",
        arn,
    )
    assert m, f"group ARN does not have the documented form for {name!r}: {arn!r}"
    return m.group(1), m.group(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group created again under the name of a deleted group carries a new UUID in its ARN,
    keeps only what the new create sent, and still resolves the same EC2 launch template.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the public AMI parameter held {ami!r}"

    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.74.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"vpc id {vpc!r}"
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )[0]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.74.8.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"subnet id {subnet!r}"

    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-arnlt-"),
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"

    name = ctx.unique_name("sim2real-xsvc-arnasg-")
    ctx.on_cleanup(lambda: _drop_group(asg, name))
    base = {
        "AutoScalingGroupName": name, "MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0,
        "VPCZoneIdentifier": subnet, "LaunchTemplate": {"LaunchTemplateId": template_id},
    }
    asg.create_auto_scaling_group(
        Tags=tag + [{"Key": "generation", "Value": "first"}], **base)
    first = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(first) == 1, f"the first create reads back {len(first)} group(s)"
    partition, first_uuid = _arn_parts(ctx, first[0]["AutoScalingGroupARN"], name)

    asg.delete_auto_scaling_group(AutoScalingGroupName=name)
    _until_unlisted(asg, name)

    asg.create_auto_scaling_group(Tags=tag, MaxInstanceLifetime=86400, **base)
    second = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(second) == 1, f"the second create reads back {len(second)} group(s)"
    group = second[0]
    again_partition, second_uuid = _arn_parts(ctx, group["AutoScalingGroupARN"], name)
    assert again_partition == partition, f"partition moved from {partition!r} to {again_partition!r}"
    assert second_uuid != first_uuid, (
        "the group created under a deleted group's name reuses that group's ARN UUID"
    )
    keys = sorted(t["Key"] for t in group["Tags"])
    assert keys == ["sim2real"], f"the new group carries tag keys {keys!r}, not only its own"
    assert group.get("MaxInstanceLifetime") == 86400, (
        f"the new group's MaxInstanceLifetime is {group.get('MaxInstanceLifetime')!r}"
    )
    assert group["LaunchTemplate"]["LaunchTemplateId"] == template_id, (
        f"the new group references {group['LaunchTemplate']!r}"
    )
    listed = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"]
    assert [t["LaunchTemplateId"] for t in listed] == [template_id], (
        f"EC2 lists {len(listed)} template(s) for the id the group references"
    )

    listing = [
        (g["AutoScalingGroupName"], g["AutoScalingGroupARN"].split(":")[6])
        for page in asg.get_paginator("describe_auto_scaling_groups").paginate(
            Filters=[{"Name": "tag:sim2real", "Values": [CHECK]}]
        )
        for g in page["AutoScalingGroups"]
    ]
    live = [n for n, u in listing if u == second_uuid]
    assert live == [name], f"the tag-filtered listing holds {len(live)} group(s) with the new UUID"
    by_arn = [n for n, u in listing if u == first_uuid]
    assert by_arn == [], f"{len(by_arn)} listed group(s) still carry the deleted group's UUID"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
