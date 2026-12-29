"""classic-load-balancer-named-at-create-reads-back-as-an-elb-traffic-source."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-load-balancer-named-at-create-reads-back-as-an-elb-traffic-source"
GROUP = "load-balancing"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _poll(ctx, read, done, what, *, cap_s=300.0):
    """Read until ``done`` holds and return the read; raise naming ``what`` when time runs out."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s, last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _absent_ok(undo, *codes):
    """A cleanup where only the resource's not-found ``codes`` mean it is already gone."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _release_then(fn, what):
    """Delete a network resource, backing off while load balancer interfaces still hold it."""
    nap = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(nap)
        nap = min(nap * 2, 30.0)
    raise AssertionError(f"{what} kept a dependency through 10 delete attempts")


def _group(asg, name):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return rows[0] if rows else None


def _end_group(ctx, asg, name):
    """Force-delete the group when it is still described, then read until it is gone."""
    if _group(asg, name) is None:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _poll(ctx, lambda: _group(asg, name), lambda g: g is None, f"group {name} deleted")


def _end_balancer(ctx, elb, ec2, name):
    """Delete the classic load balancer, then wait until its network interfaces are released."""
    elb.delete_load_balancer(LoadBalancerName=name)
    _poll(ctx, lambda: ec2.describe_network_interfaces(Filters=[
        {"Name": "description", "Values": [f"ELB {name}"]}])["NetworkInterfaces"],
        lambda nics: not nics, f"interfaces of load balancer {name} released", cap_s=600.0)


def _sources(asg, name, kind=None):
    """Every traffic source the group reports, optionally of one type, across all pages."""
    args = {"AutoScalingGroupName": name}
    if kind:
        args["TrafficSourceType"] = kind
    out = []
    while True:
        page = asg.describe_traffic_sources(**args)
        out.extend((s.get("Identifier"), s.get("Type")) for s in page["TrafficSources"])
        if not page.get("NextToken"):
            return out
        args["NextToken"] = page["NextToken"]


def _classic(asg, name):
    out = []
    for page in asg.get_paginator("describe_load_balancers").paginate(AutoScalingGroupName=name):
        out.extend(lb["LoadBalancerName"] for lb in page["LoadBalancers"])
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Classic Load Balancer named in LoadBalancerNames at create reads back as the group's elb
    traffic source, is filtered out of the elbv2 type, and leaves both views once it is detached.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribeTrafficSources.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-clbts-")
    marks = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _release_then(lambda: ec2.delete_vpc(VpcId=v), "the VPC"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.2.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _release_then(
        lambda: ec2.delete_subnet(SubnetId=s), "the subnet"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"
    # The group's security group admits nothing: the balancer is never reached.
    sg = ec2.create_security_group(GroupName=label, Description="sim2real closed group",
                                   VpcId=vpc, TagSpecifications=[
                                       {"ResourceType": "security-group", "Tags": marks}],
                                   )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _release_then(
        lambda: ec2.delete_security_group(GroupId=g), "the security group"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned GroupId {sg!r}"

    elb.create_load_balancer(
        LoadBalancerName=label,
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80,
                    "InstanceProtocol": "HTTP", "InstancePort": 80}],
        Subnets=[subnet],
        SecurityGroups=[sg],
        Scheme="internal",
        Tags=marks,
    )
    ctx.on_cleanup(lambda n=label: _end_balancer(ctx, elb, ec2, n))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAM} resolved to {image!r}, not an image id"
    template = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.nano"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_absent_ok(lambda t=template: ec2.delete_launch_template(LaunchTemplateId=t),
                              "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template!r}")

    asg.create_auto_scaling_group(
        AutoScalingGroupName=label,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=0,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        LoadBalancerNames=[label],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(lambda n=label: _end_group(ctx, asg, n))

    group = _poll(ctx, lambda: _group(asg, label), lambda g: g is not None,
                  f"group {label} described after its create", cap_s=120.0)
    assert group["LoadBalancerNames"] == [label], (
        f"the group lists load balancers {group['LoadBalancerNames']!r}, expected the one named")
    classic = _poll(ctx, lambda: _classic(asg, label), lambda names: bool(names),
                    "DescribeLoadBalancers lists the balancer named at create")
    assert classic == [label], f"DescribeLoadBalancers lists {classic!r}, expected [{label!r}]"

    every = _poll(ctx, lambda: _sources(asg, label), lambda s: bool(s),
                  "DescribeTrafficSources lists the balancer named at create")
    assert every == [(label, "elb")], (
        f"the group's traffic sources are {every!r}, expected the one Classic Load Balancer as elb")
    as_elb = _sources(asg, label, "elb")
    assert as_elb == [(label, "elb")], f"filtered to type elb the sources are {as_elb!r}"
    as_elbv2 = _sources(asg, label, "elbv2")
    assert as_elbv2 == [], f"filtered to type elbv2 the sources are {as_elbv2!r}, expected none"

    asg.detach_load_balancers(AutoScalingGroupName=label, LoadBalancerNames=[label])
    left = _poll(ctx, lambda: (_sources(asg, label), _classic(asg, label)),
                 lambda views: views == ([], []),
                 "the detached balancer leaves both the traffic source and load balancer views")
    assert left == ([], []), f"after the detach the views read {left!r}"
    assert _group(asg, label)["LoadBalancerNames"] == [], (
        "the group still lists a load balancer after the detach")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
