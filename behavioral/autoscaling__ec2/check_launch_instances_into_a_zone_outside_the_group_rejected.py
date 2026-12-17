"""launch-instances-into-a-zone-outside-the-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-into-a-zone-outside-the-group-rejected"
GROUP = "synchronous-launch"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CIDR = "10.93.0.0/16"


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


def _zone_names(ec2, count):
    """``count`` available zone names offering the instance type, in name order."""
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
    assert len(names) >= count, f"need {count} available zones offering {_TYPE}, have {names!r}"
    return names[:count]


def _delete_group_and_wait(asg, name):
    """Force-delete the group, then wait until it no longer describes (its instances are gone)."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 900
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still described 900 s after its force delete")
        time.sleep(2)


def _group(asg, name):
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]


def _tagged_instance_ids(ec2, group):
    """Ids of the group's live EC2 instances, found through its aws:autoscaling:groupName tag."""
    ids = set()
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [group]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]},
        ]
    ):
        for reservation in page["Reservations"]:
            ids.update(i["InstanceId"] for i in reservation["Instances"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """LaunchInstances naming a zone the group does not span is refused, names the group's zones and
    launches nothing in EC2; once the group gains a subnet there, the identical call lands in it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_LaunchInstances.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    group = ctx.unique_name("sim2real-xsvc-lio-")
    owner = [{"Key": "sim2real", "Value": group}]

    home, away = _zone_names(ec2, 2)
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": owner}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = {}
    for octet, zone_name in ((40, home), (41, away)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.93.{octet}.0/24", AvailabilityZone=zone_name,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": owner}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets[zone_name] = sid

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
        VPCZoneIdentifier=subnets[home],
        Tags=[{"Key": "sim2real", "Value": group, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group_and_wait(asg, group))

    def launch_away():
        return asg.launch_instances(
            AutoScalingGroupName=group, RequestedCapacity=1, ClientToken=f"{group}-away",
            AvailabilityZones=[away],
        )

    got = _refusal(launch_away)
    assert got == (
        "ValidationError",
        f"Unrecognized Availability Zone: {away}. The zones on the Auto Scaling Group are: {home}",
    ), f"launch into {away!r}, outside a group spanning only {home!r}, answered {got!r}"
    before = _group(asg, group)
    assert (before["DesiredCapacity"], before["Instances"]) == (0, []), (
        f"the refused launch changed the group: desired {before['DesiredCapacity']!r}, "
        f"{len(before['Instances'])} member(s)"
    )
    stray = _tagged_instance_ids(ec2, group)
    assert stray == set(), f"EC2 holds {len(stray)} instance(s) for the group after the refusal"
    # This immediate read is bounded by the accepted launch below: EC2 must then hold exactly the
    # one instance it answers with, so a late stray from the refused call fails that read.

    asg.update_auto_scaling_group(
        AutoScalingGroupName=group, VPCZoneIdentifier=f"{subnets[home]},{subnets[away]}"
    )
    widened = _group(asg, group)
    assert sorted(widened["AvailabilityZones"]) == sorted([home, away]), (
        f"group spans {widened['AvailabilityZones']!r} after adding the second subnet"
    )

    answer = launch_away()
    assert answer.get("Errors", []) == [], f"the restored launch reported {answer.get('Errors')!r}"
    batch = answer["Instances"][0]
    assert (batch["AvailabilityZone"], batch["SubnetId"]) == (away, subnets[away]), (
        f"the restored launch landed in {batch.get('AvailabilityZone')!r}, asked {away!r}"
    )
    launched = set(batch["InstanceIds"])
    assert len(launched) == 1, f"one instance asked, answer holds {len(launched)} ids"

    deadline = time.monotonic() + 120
    held = _tagged_instance_ids(ec2, group)
    while held != launched:
        assert time.monotonic() < deadline, (
            f"EC2 holds {len(held)} instance(s) for the group, not exactly the one launched: "
            f"{len(held - launched)} from no accepted call"
        )
        time.sleep(2)
        held = _tagged_instance_ids(ec2, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
