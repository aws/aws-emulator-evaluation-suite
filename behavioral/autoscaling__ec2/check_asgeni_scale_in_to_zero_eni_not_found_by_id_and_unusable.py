"""asgeni-scale-in-to-zero-eni-not-found-by-id-and-unusable."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "asgeni-scale-in-to-zero-eni-not-found-by-id-and-unusable"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2"]

#: Launch and termination of one t3.micro, in seconds. The budget is 480 s for each.
_SCALE_DEADLINE_S = 480


@tags("axis:happy-path", "cap:c4", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Scaling an ASG to zero deletes the instance's primary ENI, not just drops it from a listing:
    an independent read of the SAME id reports the specific not-found code, and a mutation on that
    dead id fails the same way.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = _vpc(ctx, "10.92.0.0/16")
    sub = _subnet(ctx, net, 1)
    sg = _sg(ctx, net)
    lt = _launch_template(ctx, {"ImageId": _AL2023, "InstanceType": "t3.micro",
                                "SecurityGroupIds": [sg],
                                "MetadataOptions": {"HttpTokens": "required"}})
    name = ctx.unique_name("sim2real-asgeni-asg-")
    _create_asg(ctx, AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
                LaunchTemplate={"LaunchTemplateId": lt["id"], "Version": "$Latest"},
                VPCZoneIdentifier=sub,
                Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])

    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=1, MaxSize=1,
                                  DesiredCapacity=1)
    group = _poll(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0],
        lambda g: any(i["LifecycleState"] in ("Pending", "InService") for i in g["Instances"]),
        timeout_s=float(_SCALE_DEADLINE_S), interval_s=10.0,
        description=f"group {name} has a live instance")
    members = [i for i in group["Instances"] if i["LifecycleState"] in ("Pending", "InService")]
    assert len(members) == 1, f"a max-1 group reports live members {members!r}"
    iid = members[0]["InstanceId"]

    inst = _poll(lambda: ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0],
                 lambda i: i.get("NetworkInterfaces"), timeout_s=120.0, interval_s=5.0,
                 description=f"{iid} has its primary interface attached")
    enis = [n["NetworkInterfaceId"] for n in inst["NetworkInterfaces"]]
    assert len(enis) == 1, f"{iid} should carry exactly one interface at launch; got {enis!r}"
    eni = enis[0]
    attachment = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Attachment"]
    assert (attachment["InstanceId"], attachment["Status"]) == (iid, "attached"), (
        f"{eni} should read attached to {iid}; got {attachment!r}"
    )

    # Scale back in to zero and require the SAME interface id to be gone --
    # not merely absent from a VPC-wide list, which a target that never created it would pass too.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
    _poll(lambda: ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0][
        "State"]["Name"], lambda s: s == "terminated", timeout_s=float(_SCALE_DEADLINE_S),
        interval_s=10.0, description=f"{iid} terminated")
    _poll(lambda: _code_or_ok(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])),
          lambda c: c != "OK", timeout_s=180.0, interval_s=5.0,
          description=f"{eni} stops describing after {iid} terminates")
    want = ("InvalidNetworkInterfaceID.NotFound", f"The networkInterface ID '{eni}' does not exist")
    got = _error(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni]))
    assert got == want, f"describing the dead interface {eni} returned {got!r}, expected {want!r}"
    mutated = _error(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni, Description={"Value": "sim2real-dead-eni-probe"}))
    assert mutated == want, (
        f"a mutation on the dead interface {eni} returned {mutated!r}, expected {want!r}"
    )


# ===== helpers =====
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time, so a tag search can find it."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step, where only the resource's own not-found code means it is gone."""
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
