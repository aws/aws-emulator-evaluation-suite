"""launch-instances-lands-in-the-zone-ec2-names-by-name-or-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-lands-in-the-zone-ec2-names-by-name-or-id"
GROUP = "synchronous-launch"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CIDR = "10.92.0.0/16"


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


def _two_zones(ec2):
    """Two available zones (name and id, as EC2 reports them) that offer the instance type."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    ):
        offered.update(o["Location"] for o in page["InstanceTypeOfferings"])
    zones = sorted(
        (
            (z["ZoneName"], z["ZoneId"])
            for z in ec2.describe_availability_zones(
                Filters=[{"Name": "state", "Values": ["available"]}]
            )["AvailabilityZones"]
            if z["ZoneName"] in offered
        ),
    )
    assert len(zones) >= 2, f"need two available zones offering {_TYPE}, EC2 lists {zones!r}"
    return zones[:2]


def _delete_group_and_wait(asg, name):
    """Force-delete the group, then wait until it no longer describes (its instances are gone)."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 900
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} still described 900 s after its force delete")
        time.sleep(2)


def _ec2_instance(ec2, iid, budget_s=120.0):
    """The EC2 view of ``iid``, polled through the short window before a new id describes."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            reservations = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            reservations = []
        if reservations:
            return reservations[0]["Instances"][0]
        if time.monotonic() > deadline:
            raise AssertionError(f"EC2 never described the launched instance within {budget_s:.0f} s")
        time.sleep(2)


def _group_ids_in_ec2(ec2, group):
    """Ids of the pending or running EC2 instances carrying the group's aws:autoscaling:groupName tag."""
    found = set()
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [group]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]},
        ]
    ):
        for reservation in page["Reservations"]:
            found.update(i["InstanceId"] for i in reservation["Instances"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A two-zone group launches into the zone an EC2 zone name or zone id selects, and reports the
    other half of the pair EC2 maps it to; naming neither is refused and launches nothing.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launch-instances-synchronously.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    group = ctx.unique_name("sim2real-xsvc-liz-")
    owner = [{"Key": "sim2real", "Value": group}]

    (first_name, first_id), (second_name, second_id) = _two_zones(ec2)
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": owner}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet_in = {}
    for index, zone_name in enumerate((first_name, second_name)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.92.{16 + index}.0/24", AvailabilityZone=zone_name,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": owner}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnet_in[zone_name] = sid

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
        VPCZoneIdentifier=f"{subnet_in[first_name]},{subnet_in[second_name]}",
        Tags=[{"Key": "sim2real", "Value": group, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group_and_wait(asg, group))

    got = _refusal(lambda: asg.launch_instances(
        AutoScalingGroupName=group, RequestedCapacity=1, ClientToken=f"{group}-none"
    ))
    assert got == (
        "ValidationError",
        "You must specify 1 of either AvailabilityZones, AvailabilityZoneIds, or Subnets",
    ), f"a two-zone launch naming no zone or subnet answered {got!r}"
    untouched = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert (untouched["DesiredCapacity"], untouched["Instances"]) == (0, []), (
        f"the refused launch changed the group: desired {untouched['DesiredCapacity']!r}, "
        f"{len(untouched['Instances'])} member(s)"
    )
    unasked = _group_ids_in_ec2(ec2, group)
    assert unasked == set(), f"EC2 holds {len(unasked)} instance(s) for the group after the refusal"
    # A late stray from the refused call is caught by the exact-set read after the two launches.

    by_name = asg.launch_instances(
        AutoScalingGroupName=group, RequestedCapacity=1, ClientToken=f"{group}-name",
        AvailabilityZones=[second_name],
    )
    assert by_name.get("Errors", []) == [], f"launch by zone name reported {by_name.get('Errors')!r}"
    batch = by_name["Instances"][0]
    assert (batch["AvailabilityZone"], batch["AvailabilityZoneId"]) == (second_name, second_id), (
        f"launch by zone name reports zone {batch.get('AvailabilityZone')!r} / "
        f"{batch.get('AvailabilityZoneId')!r}; EC2 maps {second_name!r} to {second_id!r}"
    )
    assert batch["SubnetId"] == subnet_in[second_name], "launch by zone name used the other zone's subnet"

    by_id = asg.launch_instances(
        AutoScalingGroupName=group, RequestedCapacity=1, ClientToken=f"{group}-id",
        AvailabilityZoneIds=[first_id],
    )
    assert by_id.get("Errors", []) == [], f"launch by zone id reported {by_id.get('Errors')!r}"
    other = by_id["Instances"][0]
    assert (other["AvailabilityZone"], other["AvailabilityZoneId"]) == (first_name, first_id), (
        f"launch by zone id reports zone {other.get('AvailabilityZone')!r} / "
        f"{other.get('AvailabilityZoneId')!r}; EC2 maps {first_id!r} to {first_name!r}"
    )
    assert other["SubnetId"] == subnet_in[first_name], "launch by zone id used the other zone's subnet"

    for answer_batch, zone_name in ((batch, second_name), (other, first_name)):
        ids = answer_batch["InstanceIds"]
        assert len(ids) == 1, f"one instance asked, answer holds {len(ids)} ids"
        inst = _ec2_instance(ec2, ids[0])
        assert inst["Placement"]["AvailabilityZone"] == zone_name, (
            f"EC2 places the instance in {inst['Placement']['AvailabilityZone']!r}, asked {zone_name!r}"
        )
        assert inst["SubnetId"] == subnet_in[zone_name], "EC2 puts the instance in another subnet"
        ec2_tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
        assert ec2_tags.get("aws:autoscaling:groupName") == group, (
            f"EC2 does not tag the instance with its group: {sorted(ec2_tags)!r}"
        )

    asked = set(batch["InstanceIds"]) | set(other["InstanceIds"])
    deadline = time.monotonic() + 120
    held = _group_ids_in_ec2(ec2, group)
    while held != asked:
        assert time.monotonic() < deadline, (
            f"EC2 holds {len(held)} instance(s) for the group, not exactly the two launched: "
            f"{len(held - asked)} from no accepted call"
        )
        time.sleep(2)
        held = _group_ids_in_ec2(ec2, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
