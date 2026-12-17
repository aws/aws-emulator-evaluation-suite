"""launch-instances-into-a-subnet-outside-the-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-into-a-subnet-outside-the-group-rejected"
GROUP = "synchronous-launch"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CIDR = "10.94.0.0/16"
_MEMBER_CIDR = "10.94.8.0/24"
_OUTSIDER_CIDR = "10.94.9.0/24"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _usable_zone(ec2):
    """An available zone offering the instance type, by both EC2 catalogues."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    ):
        offered.update(o["Location"] for o in page["InstanceTypeOfferings"])
    names = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert names, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return names[0]


def _delete_group_and_wait(asg, name):
    """Force-delete the group, then wait until it no longer describes (its instances are gone)."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 900
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still described 900 s after its force delete")
        time.sleep(2)


def _live_in_subnet(ec2, subnet_id):
    """Ids of the pending or running EC2 instances in ``subnet_id``."""
    ids = set()
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "subnet-id", "Values": [subnet_id]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]},
        ]
    ):
        for reservation in page["Reservations"]:
            ids.update(i["InstanceId"] for i in reservation["Instances"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A subnet in a zone the group spans is refused for LaunchInstances until it is one of the
    group's own subnets: the refusal names those subnets and EC2 starts nothing in it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_LaunchInstances.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    group = ctx.unique_name("sim2real-xsvc-lis-")
    owner = [{"Key": "sim2real", "Value": group}]

    zone = _usable_zone(ec2)
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": owner}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    member = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_MEMBER_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": owner}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=member), "InvalidSubnetID.NotFound"))
    outsider = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_OUTSIDER_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": owner}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=outsider), "InvalidSubnetID.NotFound"))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=group,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": owner}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))

    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=2, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=member,
        Tags=[{"Key": "sim2real", "Value": group, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group_and_wait(asg, group))

    def launch_into_outsider():
        return asg.launch_instances(
            AutoScalingGroupName=group, RequestedCapacity=1, ClientToken=f"{group}-out",
            SubnetIds=[outsider],
        )

    got = _refusal(launch_into_outsider)
    assert got == (
        "ValidationError",
        f"Unrecognized Subnet: {outsider}. The subnets on the Auto Scaling Group are: {member}",
    ), f"launch into a subnet of the group's zone that the group lacks answered {got!r}"
    state = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert (state["DesiredCapacity"], state["Instances"]) == (0, []), (
        f"the refused launch changed the group: desired {state['DesiredCapacity']!r}, "
        f"{len(state['Instances'])} member(s)"
    )
    started = _live_in_subnet(ec2, outsider)
    assert started == set(), f"EC2 runs {len(started)} instance(s) in the refused subnet"
    # This immediate read is bounded by the accepted launch below into the same subnet: EC2 must
    # then run exactly the one instance it answers with, so a late stray from the refusal fails it.

    asg.update_auto_scaling_group(AutoScalingGroupName=group, VPCZoneIdentifier=f"{member},{outsider}")
    joined = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert set(joined["VPCZoneIdentifier"].split(",")) == {member, outsider}, (
        "the group's subnet list does not hold both subnets after the update"
    )

    answer = launch_into_outsider()
    assert answer.get("Errors", []) == [], f"the launch after joining reported {answer.get('Errors')!r}"
    batch = answer["Instances"][0]
    assert batch["SubnetId"] == outsider, "the launch after joining used a subnet other than the one asked"
    launched = set(batch["InstanceIds"])
    assert len(launched) == 1, f"one instance asked, answer holds {len(launched)} ids"

    deadline = time.monotonic() + 120
    running = _live_in_subnet(ec2, outsider)
    while running != launched:
        assert time.monotonic() < deadline, (
            f"EC2 runs {len(running)} instance(s) in the joined subnet, not exactly the one launched: "
            f"{len(running - launched)} from no accepted call"
        )
        time.sleep(2)
        running = _live_in_subnet(ec2, outsider)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
