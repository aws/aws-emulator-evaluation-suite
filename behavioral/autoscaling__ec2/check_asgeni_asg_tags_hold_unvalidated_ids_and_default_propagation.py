"""asgeni-asg-tags-hold-unvalidated-ids-and-default-propagation."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "asgeni-asg-tags-hold-unvalidated-ids-and-default-propagation"
GROUP = "representation"
SERVICES = ["autoscaling", "ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Group tags whose VALUES name deleted EC2 resources are stored verbatim; PropagateAtLaunch defaults true.

    Auto Scaling never validates a tag value, so a tag naming a deleted security group or subnet
    still round-trips, and DescribeTags narrows results by key, value and propagate-at-launch.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = _vpc(ctx, "10.86.0.0/16")
    sub = _subnet(ctx, net, 1)
    gone_sg = _deleted_sg(ctx, net)
    gone_sub = _deleted_subnet(ctx, net, 2)
    lt = _launch_template(ctx, {"ImageId": _AL2023, "InstanceType": "t3.micro"})
    name = ctx.unique_name("sim2real-asgeni-asg-")
    _create_asg(ctx, AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
                LaunchTemplate={"LaunchTemplateId": lt["id"]}, VPCZoneIdentifier=sub,
                Tags=[{"Key": "Customer-SG", "Value": gone_sg},
                      {"Key": "Customer-Subnet", "Value": gone_sub, "PropagateAtLaunch": True},
                      {"Key": "AppVersion", "Value": "2", "PropagateAtLaunch": False},
                      {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])

    group = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    got = {t["Key"]: (t["Value"], t["PropagateAtLaunch"], t["ResourceType"], t["ResourceId"])
           for t in group["Tags"]}
    want = {"Customer-SG": (gone_sg, True, "auto-scaling-group", name),
            "Customer-Subnet": (gone_sub, True, "auto-scaling-group", name),
            "AppVersion": ("2", False, "auto-scaling-group", name),
            "sim2real": (CHECK, True, "auto-scaling-group", name)}
    assert got == want, f"the group's tags round-tripped as {got!r}, expected {want!r}"
    assert ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [gone_sg]}])["SecurityGroups"] == [], (
        f"the tagged group {gone_sg!r} still describes; the fault requires it absent"
    )
    by_key = asg.describe_tags(Filters=[{"Name": "auto-scaling-group", "Values": [name]},
                                        {"Name": "key", "Values": ["Customer-SG"]}])["Tags"]
    assert [(t["Key"], t["Value"]) for t in by_key] == [("Customer-SG", gone_sg)], (
        f"DescribeTags narrowed to key Customer-SG returned {by_key!r}"
    )
    by_val = asg.describe_tags(Filters=[{"Name": "auto-scaling-group", "Values": [name]},
                                        {"Name": "value", "Values": [gone_sub]}])["Tags"]
    assert [t["Key"] for t in by_val] == ["Customer-Subnet"], (
        f"DescribeTags narrowed to value {gone_sub!r} returned {by_val!r}"
    )
    no_prop = asg.describe_tags(Filters=[{"Name": "auto-scaling-group", "Values": [name]},
                                         {"Name": "propagate-at-launch", "Values": ["false"]}])["Tags"]
    assert [t["Key"] for t in no_prop] == ["AppVersion"], (
        f"propagate-at-launch=false selected {[t['Key'] for t in no_prop]!r}"
    )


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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; a resource already gone on the happy path is not a leak.

    Anything else raises, so a genuinely failed delete surfaces in ``cleanup_detail`` rather than
    being hidden.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]

#: How long a fresh instance profile may stay invisible to Auto Scaling's launch-template
#: validation, in seconds. CreateAutoScalingGroup refuses a template whose profile ARN it cannot yet
#: resolve with the same ValidationError a truly absent profile gets, so it is retried by message.
_PROFILE_VISIBLE_DEADLINE_S = 120


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asgeni-lt-")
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
    """ForceDelete, then wait until neither Auto Scaling nor EC2 sees anything of the group.

    Waiting matters: a terminating instance's ENI blocks the subnet and group deletes registered
    before this one.
    """
    from botocore.exceptions import ClientError

    try:
        ctx.client("autoscaling").delete_auto_scaling_group(AutoScalingGroupName=name,
                                                            ForceDelete=True)
    except ClientError as exc:
        if "not found" not in str(exc):
            raise
        return
    _poll(lambda: _asg_gone(ctx, name), bool, timeout_s=600.0, interval_s=10.0,
          description=f"group {name} and its instances gone")


def _create_asg(ctx, **kwargs) -> str:
    """CreateAutoScalingGroup, retrying ONLY the fresh-profile refusal, delete registered first."""
    from botocore.exceptions import ClientError

    name = kwargs["AutoScalingGroupName"]
    ctx.on_cleanup(lambda: _delete_asg(ctx, name))
    deadline = time.monotonic() + _PROFILE_VISIBLE_DEADLINE_S
    while True:
        try:
            ctx.client("autoscaling").create_auto_scaling_group(**kwargs)
            return name
        except ClientError as exc:
            if "Invalid IAM Instance Profile" not in str(exc) or time.monotonic() > deadline:
                raise
        time.sleep(3.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
