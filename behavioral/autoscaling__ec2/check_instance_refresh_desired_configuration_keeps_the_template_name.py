"""instance-refresh-desired-configuration-keeps-the-template-name."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-refresh-desired-configuration-keeps-the-template-name"
GROUP = "instance-refresh"
SERVICES = ['autoscaling', 'ec2']


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a refresh to a DesiredConfiguration launch template version, the group's LaunchTemplate
    names the template by id, name and the new version.
    """
    zones = _zones(ctx, 2)
    vpc = _vpc(ctx, "10.91.0.0/16")
    sub_a = _subnet(ctx, vpc, "10.91.1.0/24", zones[0])
    sub_b = _subnet(ctx, vpc, "10.91.2.0/24", zones[1])
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    lt = _launch_template(ctx, {"ImageId": _al2023_ami(ec2), "InstanceType": "t3.micro"})
    name = _create_asg(ctx, AutoScalingGroupName=ctx.unique_name("sim2real-asgbb-"), MinSize=0,
                       MaxSize=2, DesiredCapacity=1,
                       LaunchTemplate={"LaunchTemplateId": lt["id"], "Version": "1"},
                       VPCZoneIdentifier=f"{sub_a},{sub_b}")
    _in_service(ctx, name, 1)
    ec2.create_launch_template_version(LaunchTemplateId=lt["id"], SourceVersion="1",
                                       LaunchTemplateData={"InstanceType": "t3.small"})
    rid = asg.start_instance_refresh(
        AutoScalingGroupName=name, Preferences={"MinHealthyPercentage": 0, "InstanceWarmup": 0},
        DesiredConfiguration={"LaunchTemplate": {"LaunchTemplateId": lt["id"], "Version": "2"}},
    )["InstanceRefreshId"]
    final = _poll(lambda: asg.describe_instance_refreshes(
        AutoScalingGroupName=name, InstanceRefreshIds=[rid])["InstanceRefreshes"][0],
        lambda r: r["Status"] in ("Successful", "Failed", "Cancelled"), timeout_s=900.0,
        interval_s=15.0, description="the refresh ends")
    assert final["Status"] == "Successful", f"the refresh ended {final['Status']}"
    spec = _group(ctx, name)["LaunchTemplate"]
    assert spec == {"LaunchTemplateId": lt["id"], "LaunchTemplateName": lt["name"], "Version": "2"}, (
        f"after the refresh the group's LaunchTemplate is {spec!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tags(ctx) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgbb-")}]


def _spec(ctx, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx)}]


_ALREADY_GONE = {"InvalidGroup.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound",
                 "InvalidPlacementGroup.Unknown", "TargetGroupNotFound", "LoadBalancerNotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise


def _zones(ctx, count: int) -> list[str]:
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"]
    names = sorted(z["ZoneName"] for z in zones)
    assert len(names) >= count, f"the region offers {len(names)} zones, {count} are needed"
    return names[:count]


def _vpc(ctx, cidr: str) -> str:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _subnet(ctx, vpc: str, cidr: str, az: str) -> str:
    ec2 = ctx.client("ec2")
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]


def _al2023_ami(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 AMI in this region, by literal id: a refresh's
    DesiredConfiguration rejects a launch template whose ImageId is an SSM resolve alias."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, "describe_images found no Amazon-owned AL2023 x86_64 AMI in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asgbb-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data,
                                    TagSpecifications=_spec(ctx, "launch-template"))["LaunchTemplate"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_launch_template(LaunchTemplateName=name)))
    return {"name": name, "id": lt["LaunchTemplateId"]}


def _asg_gone(ctx, name: str) -> bool:
    asg = ctx.client("autoscaling")
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return False
    live = ctx.client("ec2").describe_instances(Filters=[
        {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
        {"Name": "instance-state-name", "Values": _LIVE_STATES}])["Reservations"]
    return not live


def _delete_asg(ctx, name: str) -> None:
    """ForceDelete, then wait until neither Auto Scaling nor EC2 sees anything of the group."""
    try:
        ctx.client("autoscaling").delete_auto_scaling_group(AutoScalingGroupName=name,
                                                            ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError" or \
                "not found" not in exc.response["Error"].get("Message", ""):
            raise
        return
    _poll(lambda: _asg_gone(ctx, name), bool, timeout_s=600.0, interval_s=10.0,
          description=f"group {name} and its instances gone")


def _create_asg(ctx, **kwargs) -> str:
    """CreateAutoScalingGroup with its delete registered first."""
    name = kwargs["AutoScalingGroupName"]
    ctx.on_cleanup(lambda: _delete_asg(ctx, name))
    ctx.client("autoscaling").create_auto_scaling_group(**kwargs)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"group {name} describes as {groups!r}"
    return groups[0]


def _in_service(ctx, name: str, count: int) -> dict:
    """Wait until the group holds exactly ``count`` InService instances; return the group."""
    return _poll(lambda: _group(ctx, name),
                 lambda g: len(g["Instances"]) == count and all(
                     i["LifecycleState"] == "InService" for i in g["Instances"]),
                 timeout_s=420.0, interval_s=5.0,
                 description=f"group {name} reaches {count} InService instances")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
