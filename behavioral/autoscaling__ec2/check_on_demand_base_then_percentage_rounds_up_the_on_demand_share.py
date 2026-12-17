"""on-demand-base-then-percentage-rounds-up-the-on-demand-share."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-demand-base-then-percentage-rounds-up-the-on-demand-share"
GROUP = "mixed-instances"
SERVICES = ["autoscaling", "ec2"]

_TYPES = ["t3.micro", "t3a.micro"]
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_DESIRED = 4
_BASE = 1
_PERCENT = 50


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


def _two_zones(ec2) -> list[str]:
    """Two available zones that offer every override type."""
    offered = None
    for kind in _TYPES:
        here = set()
        for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [kind]}],
        ):
            here.update(o["Location"] for o in page["InstanceTypeOfferings"])
        offered = here if offered is None else offered & here
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(zones) >= 2, f"fewer than two zones offer {_TYPES}: {zones!r}"
    return zones[:2]


def _members(asg, name: str) -> list:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return groups[0]["Instances"] if groups else []


def _drop_group(asg, ec2, name: str) -> None:
    """Force-delete the group, wait until it is gone, then until EC2 holds none of its instances."""
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if groups:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 900
    while True:
        left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
        alive = [
            i["InstanceId"]
            for page in ec2.get_paginator("describe_instances").paginate(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
                {"Name": "instance-state-name",
                 "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
            ])
            for r in page["Reservations"] for i in r["Instances"]
        ]
        if not left and not alive:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} or its instances {alive!r} outlived 900 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A group of 4 with OnDemandBaseCapacity 1 and 50% On-Demand above it holds 3 On-Demand and 1
    Spot instance in EC2: the base of 1 plus half of the other 3, rounded up, are On-Demand.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/mixed-instances-groups-set-up-overview.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    tag = [{"Key": "sim2real", "Value": "xsvc-od-split"}]

    vpc = ec2.create_vpc(
        CidrBlock="10.53.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned id {vpc!r}"
    subnets = []
    for n, zone in enumerate(_two_zones(ec2)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.53.{n + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), f"CreateSubnet returned id {sid!r}"
        subnets.append(sid)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-lt-"),
        LaunchTemplateData={
            "ImageId": _IMAGE, "InstanceType": _TYPES[0],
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
        AutoScalingGroupName=name, MinSize=0, MaxSize=_DESIRED, DesiredCapacity=_DESIRED,
        VPCZoneIdentifier=",".join(subnets),
        MixedInstancesPolicy={
            "LaunchTemplate": {
                "LaunchTemplateSpecification": {"LaunchTemplateId": template_id,
                                                "Version": "$Latest"},
                "Overrides": [{"InstanceType": t} for t in _TYPES],
            },
            "InstancesDistribution": {
                "OnDemandAllocationStrategy": "prioritized",
                "OnDemandBaseCapacity": _BASE,
                "OnDemandPercentageAboveBaseCapacity": _PERCENT,
                "SpotAllocationStrategy": "price-capacity-optimized",
            },
        },
        Tags=[{"Key": "sim2real", "Value": "xsvc-od-split", "PropagateAtLaunch": True}],
    )

    left = ctx.time_left()
    cap = 900.0 if left is None else max(60.0, min(900.0, left - 300.0))
    deadline = time.monotonic() + cap
    while True:
        members = _members(asg, name)
        ready = [m for m in members if m["LifecycleState"] == "InService"]
        if len(ready) == _DESIRED and len(members) == _DESIRED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the group did not reach {_DESIRED} InService members: {members!r}")
        time.sleep(2)

    ids = sorted(m["InstanceId"] for m in members)
    malformed = [i for i in ids if not re.fullmatch(r"i-[0-9a-f]{8,17}", i)]
    assert not malformed, f"the group lists malformed instance ids {malformed!r}"
    described = [
        i for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=ids)
        for r in page["Reservations"] for i in r["Instances"]
    ]
    assert sorted(i["InstanceId"] for i in described) == ids, (
        f"EC2 described {sorted(i['InstanceId'] for i in described)!r} for members {ids!r}")
    spot = [i["InstanceId"] for i in described if i.get("InstanceLifecycle") == "spot"]
    on_demand = [i["InstanceId"] for i in described if "InstanceLifecycle" not in i]
    above = _DESIRED - _BASE
    want_on_demand = _BASE + -(-above * _PERCENT // 100)
    assert len(on_demand) == want_on_demand, (
        f"EC2 holds {len(on_demand)} On-Demand of {_DESIRED}, expected {want_on_demand}; "
        f"lifecycles {[i.get('InstanceLifecycle') for i in described]!r}")
    assert len(spot) == _DESIRED - want_on_demand, (
        f"EC2 holds {len(spot)} Spot of {_DESIRED}, expected {_DESIRED - want_on_demand}; "
        f"lifecycles {[i.get('InstanceLifecycle') for i in described]!r}")
    for inst in described:
        group_tag = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}.get(
            "aws:autoscaling:groupName")
        assert group_tag == name, f"{inst['InstanceId']} carries group tag {group_tag!r}"
        assert inst["InstanceType"] in _TYPES, (
            f"{inst['InstanceId']} is {inst['InstanceType']!r}, not one of the overrides {_TYPES!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
