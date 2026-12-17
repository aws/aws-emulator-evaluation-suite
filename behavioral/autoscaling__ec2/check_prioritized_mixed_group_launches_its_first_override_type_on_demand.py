"""prioritized-mixed-group-launches-its-first-override-type-on-demand."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prioritized-mixed-group-launches-its-first-override-type-on-demand"
GROUP = "mixed-instances"
SERVICES = ["autoscaling", "ec2"]

_TEMPLATE_TYPE = "t3.nano"
_SMALL = "t3.small"
_MICRO = "t3.micro"


def _wait_for(what, read, *, budget_s):
    """Poll ``read`` to a truthy answer; raise naming ``what`` after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _limit(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _ami(ec2):
    rows = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert rows, "this region lists no Amazon-owned AL2023 x86_64 image"
    return max(rows, key=lambda i: i["CreationDate"])["ImageId"]


def _shared_zone_subnet(ec2, net):
    by_type = {}
    for offer in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TEMPLATE_TYPE, _SMALL, _MICRO]}],
    )["InstanceTypeOfferings"]:
        by_type.setdefault(offer["InstanceType"], set()).add(offer["Location"])
    common = set.intersection(*(by_type.get(t, set()) for t in (_TEMPLATE_TYPE, _SMALL, _MICRO)))
    zones = [z for z in net.availability_zones if z in common]
    assert zones, f"no zone of the network offers all three types: {by_type!r}"
    return net.subnets[zones[0]]


def _ec2_type(ec2, instance_id):
    rows = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]]
    assert len(rows) == 1, f"describe_instances returned {len(rows)} entries for one id"
    return rows[0]["InstanceType"], rows[0].get("InstanceLifecycle"), rows[0]["State"]["Name"]


def _serving(asg, name):
    return [i for g in asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
            for i in g["Instances"] if i["LifecycleState"] == "InService"]


def _retire_group(asg, ec2, name, budget_s):
    """Force-delete the group and wait until it and its instances are gone."""
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if not rows:
        return
    ids = [i["InstanceId"] for i in rows[0]["Instances"]]
    if rows[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for("group deleted", lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], budget_s=budget_s)
    for iid in ids:
        _wait_for("member terminated", lambda i=iid: _ec2_type(ec2, i)[2] == "terminated",
                  budget_s=budget_s)


def _retire_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With the prioritized On-Demand strategy a mixed instances group launches the first override
    type, not the template's type or the cheaper one: two groups that list the same two types in
    opposite orders each launch an On-Demand instance of their own first entry.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/allocation-strategies.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    base = ctx.unique_name("sim2real-xsvc-asgmix-")

    subnet = _shared_zone_subnet(ec2, net)
    template = ec2.create_launch_template(
        LaunchTemplateName=base,
        LaunchTemplateData={
            "ImageId": _ami(ec2),
            "InstanceType": _TEMPLATE_TYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "AssociatePublicIpAddress": False,
                                   "Groups": [net.security_group_id], "DeleteOnTermination": True}],
            "TagSpecifications": [{"ResourceType": "volume",
                                   "Tags": [{"Key": "sim2real", "Value": base}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": base}]}],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: _retire_template(ec2, t))
    assert template_id.startswith("lt-"), f"launch template id has an unexpected form: {template_id!r}"

    orders = {f"{base}-a": [_SMALL, _MICRO], f"{base}-b": [_MICRO, _SMALL]}
    for name, order in orders.items():
        asg.create_auto_scaling_group(
            AutoScalingGroupName=name,
            MixedInstancesPolicy={
                "LaunchTemplate": {
                    "LaunchTemplateSpecification": {"LaunchTemplateId": template_id,
                                                    "Version": "$Latest"},
                    "Overrides": [{"InstanceType": t} for t in order],
                },
                "InstancesDistribution": {
                    "OnDemandAllocationStrategy": "prioritized",
                    "OnDemandBaseCapacity": 0,
                    "OnDemandPercentageAboveBaseCapacity": 100,
                },
            },
            MinSize=1, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=subnet,
            Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
                   "ResourceId": name, "ResourceType": "auto-scaling-group"}],
        )
        ctx.on_cleanup(lambda n=name: _retire_group(asg, ec2, n, _limit(ctx, 900.0)))

    for name, order in orders.items():
        group = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
        held = [o["InstanceType"] for o in group["MixedInstancesPolicy"]["LaunchTemplate"]["Overrides"]]
        assert held == order, f"group {name[-1]} holds overrides {held!r}, expected {order!r}"
        members = _wait_for(f"an in-service instance in group {name[-1]}", lambda n=name: _serving(asg, n),
                            budget_s=_limit(ctx, 600.0))
        assert len(members) == 1, f"group {name[-1]} has {len(members)} instances in service, expected 1"
        member = members[0]
        assert member["InstanceId"].startswith("i-"), (
            f"instance id has an unexpected form: {member['InstanceId']!r}")
        assert member["InstanceType"] == order[0], (
            f"group {name[-1]} with priority {order!r} launched {member['InstanceType']!r}")
        launched, lifecycle, _ = _ec2_type(ec2, member["InstanceId"])
        assert launched == order[0], (
            f"EC2 reports group {name[-1]}'s instance as {launched!r}, expected {order[0]!r}")
        assert lifecycle is None, f"group {name[-1]}'s instance has lifecycle {lifecycle!r}, not On-Demand"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
