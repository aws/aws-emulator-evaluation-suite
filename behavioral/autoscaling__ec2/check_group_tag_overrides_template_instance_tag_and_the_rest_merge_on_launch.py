"""group-tag-overrides-template-instance-tag-and-the-rest-merge-on-launch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-tag-overrides-template-instance-tag-and-the-rest-merge-on-launch"
GROUP = "tag-propagation"
SERVICES = ["autoscaling", "ec2"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_OWNER = {"Key": "sim2real", "Value": CHECK}
_ALIVE = ["pending", "running", "stopping", "stopped", "shutting-down"]


def _wait_for(read, done, what: str, budget_s: float = 420.0):
    """Read until ``done(value)``; the pause grows from 2 s so a ready target answers at once."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        value = read()
    return value


def _gone_ok(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _usable_zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"
    return zones[0]


def _network(ctx, ec2) -> str:
    """A private VPC with one subnet, each deleted after everything placed in it."""
    label = [{"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-tagmerge-")}, _OWNER]
    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.8.0/24",
                               AvailabilityZone=_usable_zone(ec2), TagSpecifications=[
                                   {"ResourceType": "subnet", "Tags": label}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))
    return subnet


def _delete_subnet(ec2, subnet: str) -> None:
    """A just-terminated instance can hold its interface briefly: retry a few times, then raise."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))


def _group_instances(asg, name: str) -> list:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return groups[0]["Instances"] if groups else []


def _live_ids(ec2, name: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": _ALIVE}])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _drop_group(asg, ec2, name: str) -> None:
    """Force-delete the group, then wait until neither service reports it or a live instance."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            raise
    _wait_for(lambda: (asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], _live_ids(ec2, name)),
        lambda seen: not seen[0] and not seen[1], f"group {name} and its instances to be gone",
        budget_s=600.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launched instance carries the union of its template's instance tags and the group's
    propagated tags, the group's value wins on a shared key, and no group tag reaches the volume.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-tagging.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    subnet = _network(ctx, ec2)

    template_name = ctx.unique_name("sim2real-xsvc-tagmerge-lt-")
    created = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={
            "ImageId": _IMAGE, "InstanceType": _TYPE,
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": [
                    _OWNER, {"Key": "tier", "Value": "from-template"},
                    {"Key": "template-only", "Value": "kept"}]},
                {"ResourceType": "volume", "Tags": [
                    _OWNER, {"Key": "disk-note", "Value": "from-template"}]}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_OWNER]}],
    )["LaunchTemplate"]
    template_id = created["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound"))
    assert template_id.startswith("lt-"), f"launch template id has the wrong form: {template_id!r}"

    name = ctx.unique_name("sim2real-xsvc-tagmerge-asg-")
    ctx.on_cleanup(lambda: _drop_group(asg, ec2, name))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=subnet,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Default"},
        Tags=[
            {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
            {"Key": "tier", "Value": "from-group", "PropagateAtLaunch": True},
            {"Key": "group-only", "Value": "carried", "PropagateAtLaunch": True},
            {"Key": "group-held", "Value": "stays-on-group", "PropagateAtLaunch": False}])

    members = _wait_for(lambda: _group_instances(asg, name),
                        lambda m: len(m) == 1 and m[0]["LifecycleState"] == "InService",
                        f"group {name} to hold one InService instance")
    instance_id = members[0]["InstanceId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
                                    "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), f"instance id has the wrong form: {instance_id!r}"

    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    on_instance = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
    expected = {"sim2real": CHECK, "tier": "from-group", "template-only": "kept",
                "group-only": "carried", "aws:autoscaling:groupName": name,
                "aws:ec2launchtemplate:id": template_id}
    wrong = {k: (v, on_instance.get(k)) for k, v in expected.items() if on_instance.get(k) != v}
    assert not wrong, f"instance tags differ from the merged set (expected, actual): {wrong!r}"
    assert "group-held" not in on_instance, (
        f"a group tag with PropagateAtLaunch false reached the instance: {on_instance!r}")

    volumes = [m["Ebs"]["VolumeId"] for m in instance["BlockDeviceMappings"] if "Ebs" in m]
    assert len(volumes) == 1, f"expected one root volume, got {volumes!r}"
    volume = ec2.describe_volumes(VolumeIds=volumes)["Volumes"][0]
    on_volume = {t["Key"]: t["Value"] for t in volume.get("Tags", [])}
    assert on_volume.get("disk-note") == "from-template", (
        f"the template's volume tag is missing from the root volume: {on_volume!r}")
    leaked = {k for k in ("tier", "group-only", "group-held") if k in on_volume}
    assert not leaked, f"group tags reached the EBS volume: {sorted(leaked)!r} in {on_volume!r}"

    version = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["$Default"])["LaunchTemplateVersions"][0]
    spec = [s for s in version["LaunchTemplateData"]["TagSpecifications"]
            if s["ResourceType"] == "instance"][0]
    template_tier = {t["Key"]: t["Value"] for t in spec["Tags"]}.get("tier")
    assert template_tier == "from-template", (
        f"the template's own tier tag reads {template_tier!r} after the launch, not 'from-template'")
    group_tags = {t["Key"]: (t["Value"], t["PropagateAtLaunch"]) for t in asg.describe_tags(
        Filters=[{"Name": "auto-scaling-group", "Values": [name]}])["Tags"]}
    assert group_tags.get("group-held") == ("stays-on-group", False), (
        f"the group's non-propagated tag reads {group_tags.get('group-held')!r}")

    _drop_group(asg, ec2, name)
    final = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert final["State"]["Name"] == "terminated", (
        f"the group's instance is {final['State']['Name']!r} after the forced delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
