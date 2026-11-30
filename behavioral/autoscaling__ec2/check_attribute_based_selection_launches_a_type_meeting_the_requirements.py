"""attribute-based-selection-launches-a-type-meeting-the-requirements."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-based-selection-launches-a-type-meeting-the-requirements"
GROUP = "mixed-instances"
SERVICES = ['autoscaling', 'ec2', 'ssm']


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A group using attribute-based instance type selection launches an instance whose vCPU and memory
    fall inside the InstanceRequirements, not the launch template's own smaller type.
    """
    zones = _zones(ctx, 2)
    vpc = _vpc(ctx, "10.91.0.0/16")
    sub_a = _subnet(ctx, vpc, "10.91.1.0/24", zones[0])
    sub_b = _subnet(ctx, vpc, "10.91.2.0/24", zones[1])
    ec2 = ctx.client("ec2")
    lt = _launch_template(ctx, {"ImageId": _al2023_ami(ctx), "InstanceType": "t3.micro"})
    name = _create_asg(
        ctx, AutoScalingGroupName=ctx.unique_name("sim2real-asgbb-"), MinSize=0, MaxSize=1,
        DesiredCapacity=1, VPCZoneIdentifier=f"{sub_a},{sub_b}",
        MixedInstancesPolicy={"LaunchTemplate": {
            "LaunchTemplateSpecification": {"LaunchTemplateId": lt["id"], "Version": "$Latest"},
            "Overrides": [{"InstanceRequirements": {
                "VCpuCount": {"Min": 2, "Max": 2}, "MemoryMiB": {"Min": 8192, "Max": 8192},
                "AllowedInstanceTypes": ["m5.large", "m6i.large", "t3.micro"]}}]},
            "InstancesDistribution": {"OnDemandPercentageAboveBaseCapacity": 100}})
    group = _in_service(ctx, name, 1)
    itype = _ec2_instance(ctx, group["Instances"][0]["InstanceId"])["InstanceType"]
    info = ec2.describe_instance_types(InstanceTypes=[itype])["InstanceTypes"][0]
    got = (info["VCpuInfo"]["DefaultVCpus"], info["MemoryInfo"]["SizeInMiB"])
    assert got == (2, 8192), (
        f"the group launched {itype} with (vCPU, MiB) {got}, outside the requirements (2, 8192)")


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


def _al2023_ami(ctx) -> str:
    """The current Amazon Linux 2023 AMI id, resolved so a mixed-instances launch template names a
    concrete image rather than an SSM alias CreateAutoScalingGroup cannot resolve for it.
    """
    param = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    value = ctx.client("ssm").get_parameter(Name=param)["Parameter"]["Value"]
    assert value.startswith("ami-"), f"{param} did not resolve to an AMI: {value!r}"
    return value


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


def _ec2_instance(ctx, instance_id: str) -> dict:
    return ctx.client("ec2").describe_instances(
        InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
