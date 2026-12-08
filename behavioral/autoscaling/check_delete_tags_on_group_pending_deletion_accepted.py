"""delete-tags-on-group-pending-deletion-accepted."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "delete-tags-on-group-pending-deletion-accepted"
GROUP = "tagging"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"


def _poll(read, what, budget_s):
    """Re-read until ``read()`` is truthy, backing off from 2 s; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _groups(asg, name):
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _usable_zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _group_teardown(ctx, ec2, asg, name, done):
    """Force-delete ``name`` unless already deleting, then wait until it and its instances are gone."""

    def undo():
        groups = _groups(asg, name)
        if groups and groups[0].get("Status") != "Delete in progress":
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        budget = max(120.0, min(900.0, ctx.time_left() - 30.0))
        _poll(lambda: not _groups(asg, name), f"group {name} deleted", budget)

        def instances_ended():
            reservations = ec2.describe_instances(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
                {"Name": "instance-state-name",
                 "Values": ["pending", "running", "shutting-down", "stopping", "stopped"]},
            ])["Reservations"]
            return not any(r["Instances"] for r in reservations)

        _poll(instances_ended, f"instances of {name} terminated", budget)
        done.add(name)

    return undo


def _network_teardown(undo, needs, done, what):
    """Delete a network piece only once every group placed in it is confirmed gone."""

    def run_undo():
        left = sorted(set(needs) - done)
        if left:
            raise AssertionError(f"{what} kept: groups {left!r} not confirmed deleted")
        undo()

    return run_undo


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags on a group whose deletion is under way is accepted, not refused as in use: the
    removed key leaves the group's tags while the key it did not name stays listed.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-asg-tdel-")
    drop_key = ctx.unique_name("sim2real-drop-")
    keep_key = ctx.unique_name("sim2real-keep-")
    done: set = set()

    zone = _usable_zone(ec2)
    vpc_id = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": name},
                                        {"Key": "Name", "Value": name}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), (name,), done,
                                     f"vpc {vpc_id}"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.84.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), (name,),
                                     done, f"subnet {subnet_id}"))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned id {subnet_id!r}"

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": _INSTANCE_TYPE,
            "TagSpecifications": [{"ResourceType": "instance",
                                   "Tags": [{"Key": "sim2real", "Value": name}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: ec2.delete_launch_template(LaunchTemplateId=t))
    assert template_id.startswith("lt-"), f"CreateLaunchTemplate returned id {template_id!r}"

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True},
              {"Key": drop_key, "Value": "one", "PropagateAtLaunch": False},
              {"Key": keep_key, "Value": "two", "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(_group_teardown(ctx, ec2, asg, name, done))

    budget = max(120.0, min(480.0, ctx.time_left() - 300.0))
    _poll(lambda: [i for i in _groups(asg, name)[0]["Instances"]
                   if i["LifecycleState"] == "InService"], f"an InService instance in {name}", budget)
    _poll(lambda: all(a["StatusCode"] in ("Successful", "Failed", "Cancelled") for a in
                      asg.describe_scaling_activities(AutoScalingGroupName=name)["Activities"]),
          f"scaling activities of {name} finished", budget)

    def tag_keys():
        pages = asg.get_paginator("describe_tags").paginate(
            Filters=[{"Name": "auto-scaling-group", "Values": [name]}])
        return sorted(t["Key"] for page in pages for t in page["Tags"])

    before = tag_keys()
    assert before == sorted(["sim2real", drop_key, keep_key]), f"tags before delete: {before!r}"

    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deleting = [g.get("Status") for g in _groups(asg, name)]
    assert deleting == ["Delete in progress"], (
        f"after ForceDelete the group should list once as pending delete, read {deleting!r}")
    asg.delete_tags(Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group",
                           "Key": drop_key}])

    def keys_without_dropped():
        keys = tag_keys()
        return keys if drop_key not in keys else None

    after = _poll(keys_without_dropped, f"key removed from {name}", 60.0)
    assert after == sorted(["sim2real", keep_key]), (
        f"after DeleteTags on the deleting group the tags read {after!r}")
    still = [g.get("Status") for g in _groups(asg, name)]
    assert still == ["Delete in progress"], (
        f"the tag read should fall inside the pending-delete window, group status {still!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
