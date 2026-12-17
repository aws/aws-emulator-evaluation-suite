"""update-group-maintenance-policy-min-healthy-101-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-maintenance-policy-min-healthy-101-rejected"
GROUP = "validation"
SERVICES = ["autoscaling", "ec2"]

AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
INSTANCE_TYPE = "t3.micro"
START = {"MinHealthyPercentage": 90, "MaxHealthyPercentage": 120}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {out!r}")


def _ec2_teardown(undo, not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise
    return run_undo


def _first_zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE!r}: offerings {sorted(offered)!r}"
    return zones[0]


def _own_subnet(ctx, ec2, name: str) -> str:
    """Create a VPC with one subnet for the group and return the subnet id."""
    tag = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.4.0/24", AvailabilityZone=_first_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                 "InvalidSubnetID.NotFound"))
    return subnet_id


def _describe(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(asg, name: str) -> None:
    if _describe(asg, name):
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 600
    while True:
        if not _describe(asg, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still describes 600 s after its delete")
        time.sleep(2)


def _policy(asg, name: str):
    return _describe(asg, name)[0].get("InstanceMaintenancePolicy")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAutoScalingGroup refuses an instance maintenance policy whose MinHealthyPercentage is
    101, one past its 0-100 range, keeps the stored policy, and accepts 100 in a following update.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/instance-maintenance-policy-overview-and-considerations.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-imp-")
    subnet_id = _own_subnet(ctx, ec2, name)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{AMI_PARAMETER}", "InstanceType": INSTANCE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                                 "InvalidLaunchTemplateId.NotFound"))

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Default"},
        VPCZoneIdentifier=subnet_id, InstanceMaintenancePolicy=dict(START),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, name))
    assert _policy(asg, name) == START, f"the created group holds {_policy(asg, name)!r}"

    over = {"MinHealthyPercentage": 101, "MaxHealthyPercentage": 200}
    got = _refusal(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name, InstanceMaintenancePolicy=over))
    assert got == ("ValidationError", "1 validation error detected: Value '101' at "
                   "'instanceMaintenancePolicy.minHealthyPercentage' failed to satisfy constraint: "
                   "Member must have value less than or equal to 100"), (
        f"MinHealthyPercentage 101 answered {got!r}")
    kept = _policy(asg, name)
    assert kept == START, f"a refused update must keep {START!r}, the group holds {kept!r}"

    edge = {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200}
    asg.update_auto_scaling_group(AutoScalingGroupName=name, InstanceMaintenancePolicy=edge)
    now = _policy(asg, name)
    assert now == edge, f"MinHealthyPercentage 100 must be stored as {edge!r}, the group holds {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
