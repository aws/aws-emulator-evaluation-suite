"""create-group-with-min-healthy-percentage-101-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-with-min-healthy-percentage-101-rejected"
GROUP = "validation"
SERVICES = ["autoscaling", "ec2"]

AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
INSTANCE_TYPE = "t3.micro"
EXPECTED = ("ValidationError", "1 validation error detected: Value '101' at "
            "'instanceMaintenancePolicy.minHealthyPercentage' failed to satisfy constraint: "
            "Member must have value less than or equal to 100")


def _refused(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; a success is a failure of the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _undo(fn, gone_code: str):
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return go


def _subnet(ctx, ec2, label: str) -> str:
    """The check's own VPC and subnet, in a zone that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE!r}: offerings {sorted(offered)!r}"
    tags_ = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags_}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    return subnet_id


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _drop_group(asg, name: str) -> None:
    if _groups(asg, name):
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 600
    while True:
        if not _groups(asg, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still describes 600 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup refuses MinHealthyPercentage 101 and creates no group, while the
    same request with the range's ends, 0 and 100, creates a group that stores each value.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/instance-maintenance-policy-overview-and-considerations.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    base = ctx.unique_name("sim2real-xsvc-impc-")
    subnet_id = _subnet(ctx, ec2, base)
    template_id = ec2.create_launch_template(
        LaunchTemplateName=base,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{AMI_PARAMETER}", "InstanceType": INSTANCE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                         "InvalidLaunchTemplateId.NotFound"))

    def create(group: str, policy: dict) -> None:
        asg.create_auto_scaling_group(
            AutoScalingGroupName=group, MinSize=0, MaxSize=0, DesiredCapacity=0,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Default"},
            VPCZoneIdentifier=subnet_id, InstanceMaintenancePolicy=policy,
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])

    refused_name = f"{base}-over"
    # Registered first: if the refusal is wrongly accepted, the group it made is still deleted.
    ctx.on_cleanup(lambda: _drop_group(asg, refused_name))
    got = _refused(lambda: create(refused_name, {"MinHealthyPercentage": 101,
                                                 "MaxHealthyPercentage": 200}))
    assert got == EXPECTED, f"MinHealthyPercentage 101 on create answered {got!r}"
    assert _groups(asg, refused_name) == [], (
        f"a refused create must leave no group, it describes {_groups(asg, refused_name)!r}")

    for suffix, policy in (("low", {"MinHealthyPercentage": 0, "MaxHealthyPercentage": 100}),
                           ("high", {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200})):
        group = f"{base}-{suffix}"
        ctx.on_cleanup(lambda g=group: _drop_group(asg, g))
        create(group, policy)
        found = _groups(asg, group)
        assert len(found) == 1, f"the accepted create of {group} describes {found!r}"
        stored = found[0].get("InstanceMaintenancePolicy")
        assert stored == policy, f"{group} must store {policy!r}, it holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
