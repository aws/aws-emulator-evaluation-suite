"""group-on-a-launch-template-naming-a-host-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-on-a-launch-template-naming-a-host-id-rejected"
GROUP = "validation"
SERVICES = ["autoscaling", "ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# A well-formed Dedicated Host id that this check never allocates: nothing is billed.
_HOST_ID = "h-0a1b2c3d4e5f60718"
_HOST_MESSAGE = "Incompatible launch template: Tenancy host ID is not supported for Auto Scaling."


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *codes):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _network(ctx, ec2) -> str:
    """A tagged VPC and one subnet of the check's own."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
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
        VpcId=vpc, CidrBlock="10.73.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"subnet id {subnet!r}"
    return subnet


def _drop_group(asg, name: str) -> None:
    """Force-delete a group of the check's own and wait until no read returns it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    deadline = time.monotonic() + 300
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still listed 300 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group built from a launch template version that names a Dedicated Host id is refused
    with InvalidQueryParameter and never created; the version without it builds the group.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the public AMI parameter held {ami!r}"
    subnet = _network(ctx, ec2)

    template_name = ctx.unique_name("sim2real-xsvc-hostlt-")
    created = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": "t3.micro",
            "Placement": {"Tenancy": "host", "HostId": _HOST_ID},
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]
    template_id = created["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"
    plain = ec2.create_launch_template_version(
        LaunchTemplateId=template_id,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
    )["LaunchTemplateVersion"]
    assert plain["VersionNumber"] == 2, f"the second version is numbered {plain['VersionNumber']!r}"
    stored = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["1"]
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"]["Placement"]
    assert stored.get("HostId") == _HOST_ID, f"version 1 stores placement {stored!r}"

    name = ctx.unique_name("sim2real-xsvc-hostasg-")
    ctx.on_cleanup(lambda: _drop_group(asg, name))
    shape = {
        "AutoScalingGroupName": name, "MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0,
        "VPCZoneIdentifier": subnet, "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    got = _refusal(lambda: asg.create_auto_scaling_group(
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "1"}, **shape))
    assert got == ("InvalidQueryParameter", _HOST_MESSAGE), (
        f"a group on the host-id version answered {got!r}, wanted ('InvalidQueryParameter', {_HOST_MESSAGE!r})"
    )
    left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert left == [], f"the refused create left {len(left)} group(s) named {name!r}"

    asg.create_auto_scaling_group(
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "2"}, **shape)
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"the control create reads back {len(groups)} group(s)"
    ref = groups[0]["LaunchTemplate"]
    assert (ref["LaunchTemplateId"], ref["Version"]) == (template_id, "2"), (
        f"the control group references {ref!r}"
    )

    got = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "1"},
    ))
    assert got == ("InvalidQueryParameter", _HOST_MESSAGE), (
        f"moving the group onto the host-id version answered {got!r}"
    )
    after = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert after[0]["LaunchTemplate"]["Version"] == "2", (
        f"the refused update moved the group to {after[0]['LaunchTemplate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
