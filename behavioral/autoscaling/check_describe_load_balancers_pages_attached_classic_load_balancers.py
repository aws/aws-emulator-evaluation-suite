"""describe-load-balancers-pages-attached-classic-load-balancers."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-load-balancers-pages-attached-classic-load-balancers"
GROUP = "pagination"
SERVICES = ["autoscaling"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _gone_ok(undo, *absent_codes: str):
    """Cleanup wrapper: the named codes mean already deleted, any other failure raises."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read`` until ``done`` holds; raises naming ``what`` when the budget ends."""
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _drop_subnet(ctx, ec2, subnet: str) -> None:
    """Wait until the load balancers' interfaces have left the subnet, then delete it."""
    _wait_for(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet]}]
        )["NetworkInterfaces"],
        lambda enis: not enis,
        f"release of the network interfaces in {subnet}",
        max(120.0, min(900.0, ctx.time_left() - 60)),
    )
    try:
        ec2.delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _network(ctx, ec2) -> str:
    """A VPC and one subnet of this check's own, in an available zone; returns the subnet id."""
    vpc = ec2.create_vpc(
        CidrBlock="10.96.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc returned id {vpc!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.96.16.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, ec2, subnet))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    return subnet


def _internal_clb(ctx, elb, subnet: str) -> str:
    """An internal classic load balancer in the check's own subnet, reachable from no network."""
    name = ctx.unique_name("sim2real-clbpg-")[:32].rstrip("-")
    dns = elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstanceProtocol": "TCP", "InstancePort": 80}],
        Subnets=[subnet],
        Scheme="internal",
        Tags=_TAG,
    )["DNSName"]
    ctx.on_cleanup(lambda: elb.delete_load_balancer(LoadBalancerName=name))
    assert dns.lower().startswith(f"internal-{name}".lower()), f"CreateLoadBalancer returned DNS name {dns!r}"
    return name


def _delete_group(ctx, asg, group: str) -> None:
    """Force-delete the group and poll until no read returns it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err.get("Message", "")):
            raise
    _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"],
        lambda groups: not groups,
        f"deletion of group {group}",
        max(60.0, min(600.0, ctx.time_left() - 30)),
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxRecords 1, a group's two classic load balancers come back one per page: the first
    page hands a NextToken, passing it back returns the other, none repeats and the last page has
    no token.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")

    subnet = _network(ctx, ec2)
    names = sorted([_internal_clb(ctx, elb, subnet), _internal_clb(ctx, elb, subnet)])

    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-clbpg-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))

    group = ctx.unique_name("sim2real-clbpg-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        LoadBalancerNames=names,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))

    # The unpaged read is the control: both load balancers on one page, no continuation.
    whole = _wait_for(
        lambda: asg.describe_load_balancers(AutoScalingGroupName=group),
        lambda r: len(r["LoadBalancers"]) == 2,
        "listing of both attached load balancers",
        max(30.0, min(120.0, ctx.time_left() - 300)),
    )
    got_whole = sorted(lb["LoadBalancerName"] for lb in whole["LoadBalancers"])
    assert got_whole == names, f"the unpaged read listed {got_whole!r}, expected the two attached"
    assert "NextToken" not in whole, f"the unpaged read carried a NextToken: {whole.get('NextToken')!r}"

    first = asg.describe_load_balancers(AutoScalingGroupName=group, MaxRecords=1)
    first_names = [lb["LoadBalancerName"] for lb in first["LoadBalancers"]]
    assert len(first_names) == 1, f"the first page of MaxRecords 1 held {first_names!r}"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"the first page held back one entry but had no NextToken: {first!r}"

    second = asg.describe_load_balancers(AutoScalingGroupName=group, MaxRecords=1, NextToken=token)
    second_names = [lb["LoadBalancerName"] for lb in second["LoadBalancers"]]
    assert len(second_names) == 1, f"the second page of MaxRecords 1 held {second_names!r}"
    assert second_names != first_names, f"the second page repeated the first page's {first_names!r}"
    assert sorted(first_names + second_names) == names, (
        f"the two pages together held {sorted(first_names + second_names)!r}, expected {names!r}"
    )
    assert "NextToken" not in second, f"the last page still carried a NextToken: {second.get('NextToken')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
