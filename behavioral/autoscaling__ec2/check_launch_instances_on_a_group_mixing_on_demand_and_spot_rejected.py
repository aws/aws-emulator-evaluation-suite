"""launch-instances-on-a-group-mixing-on-demand-and-spot-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-instances-on-a-group-mixing-on-demand-and-spot-rejected"
GROUP = "synchronous-launch"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE = ["pending", "running", "stopping", "stopped", "shutting-down"]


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
    raise AssertionError(f"the launch was expected to be refused but was accepted: {answer!r}")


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


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"group {name} describes as {groups!r}"
    return groups[0]


def _ec2_members(ec2, name: str) -> list[str]:
    return sorted(
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
            {"Name": "instance-state-name", "Values": _LIVE},
        ])
        for r in page["Reservations"] for i in r["Instances"]
    )


def _drop_group(asg, ec2, name: str) -> None:
    """Force-delete the group, wait until it is gone, then until EC2 holds none of its instances."""
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 900
    while True:
        left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
        alive = _ec2_members(ec2, name)
        if not left and not alive:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} or its instances {alive!r} outlived 900 s")
        time.sleep(2)


def _policy(template_id: str, percent: int) -> dict:
    return {
        "LaunchTemplate": {
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
            "Overrides": [{"InstanceType": _TYPE}],
        },
        "InstancesDistribution": {
            "OnDemandBaseCapacity": 0,
            "OnDemandPercentageAboveBaseCapacity": percent,
        },
    }


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """LaunchInstances on a group whose distribution is 50% On-Demand and 50% Spot is refused with no
    instance launched and desired capacity unchanged; at 100% On-Demand the same call launches one.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/launch-instances-synchronously.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    tag = [{"Key": "sim2real", "Value": "xsvc-sync-mixed"}]

    vpc = ec2.create_vpc(
        CidrBlock="10.58.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned id {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.58.1.0/24", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), f"CreateSubnet returned id {subnet!r}"

    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-lt-"),
        LaunchTemplateData={
            "ImageId": _IMAGE, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "volume", "Tags": tag}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]+", template_id), (
        f"CreateLaunchTemplate returned id {template_id!r}")

    name = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _drop_group(asg, ec2, name))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=0,
        VPCZoneIdentifier=subnet, MixedInstancesPolicy=_policy(template_id, 50),
        Tags=[{"Key": "sim2real", "Value": "xsvc-sync-mixed", "PropagateAtLaunch": True}],
    )

    def launch(token: str):
        return asg.launch_instances(
            AutoScalingGroupName=name, RequestedCapacity=1, SubnetIds=[subnet],
            ClientToken=token, RetryStrategy="none",
        )

    refused = _refusal(lambda: launch(ctx.unique_name("refused-")))
    expected = (
        "ValidationError",
        "Your MixedInstancesPolicy must use a single market option in order to use this API 0 "
        "your OnDemandPercentageAboveBaseCapacity must be either 0 or 100",
    )
    assert refused == expected, (
        f"LaunchInstances on a mixed On-Demand and Spot group was answered {refused!r}")
    held = _group(asg, name)
    assert held["DesiredCapacity"] == 0 and held["Instances"] == [], (
        f"the refused launch changed the group: desired {held['DesiredCapacity']!r}, "
        f"members {held['Instances']!r}")
    assert _ec2_members(ec2, name) == [], "EC2 holds an instance for the group after the refusal"

    asg.update_auto_scaling_group(
        AutoScalingGroupName=name, MixedInstancesPolicy=_policy(template_id, 100))
    answer = launch(ctx.unique_name("accepted-"))
    assert answer.get("Errors", []) == [], f"the On-Demand launch reported {answer.get('Errors')!r}"
    launched = [i for entry in answer["Instances"] for i in entry["InstanceIds"]]
    markets = [entry["MarketType"] for entry in answer["Instances"]]
    malformed = [i for i in launched if not re.fullmatch(r"i-[0-9a-f]{8,17}", i)]
    assert not malformed, f"LaunchInstances returned malformed instance ids {malformed!r}"
    assert len(launched) == 1 and markets == ["on-demand"], (
        f"the On-Demand launch answered {answer['Instances']!r}")

    deadline = time.monotonic() + 120
    while _ec2_members(ec2, name) != launched:
        if time.monotonic() > deadline:
            raise AssertionError(f"EC2 never described exactly {launched!r} for the group")
        time.sleep(2)
    described = ec2.describe_instances(InstanceIds=launched)["Reservations"][0]["Instances"][0]
    assert "InstanceLifecycle" not in described, (
        f"the launched instance has lifecycle {described.get('InstanceLifecycle')!r}, not On-Demand")
    assert _group(asg, name)["DesiredCapacity"] == 1, "the accepted launch did not raise desired to 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
