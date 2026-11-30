"""asgdx-desired-capacity-above-max-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "asgdx-desired-capacity-above-max-rejected"
GROUP = "validation"
SERVICES = ['autoscaling', 'ec2']

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup with DesiredCapacity above MaxSize is rejected with ValidationError
    and creates no group, while the identical shape with Desired inside MaxSize succeeds."""
    asg = ctx.client("autoscaling")
    tok = ctx.unique_name("sim2real-asgdx-cap-")
    net = _network(ctx, tok)
    sg = _bare_sg(ctx, net["vpc"], tok)
    lt = _launch_template(ctx, tok, sg)

    bad_name = ctx.unique_name("sim2real-asgdx-cap-bad-")
    # Registered before the call: an over-permissive target that creates the group anyway must
    # still be cleaned up.
    ctx.on_cleanup(lambda: _delete_group_if_present(ctx, bad_name))
    got = _error(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=bad_name, VPCZoneIdentifier=net["subnet"],
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=2))
    assert got == ("ValidationError", "Desired capacity:2 must be between the specified "
                   "min size:0 and max size:1"), (
        f"CreateAutoScalingGroup with DesiredCapacity=2 over MaxSize=1 was answered {got!r}"
    )
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[bad_name])["AutoScalingGroups"]
    assert groups == [], f"the rejected create left a group behind: {groups!r}"

    # Positive control: the identical shape with desired inside bounds creates the group.
    name = _asg(ctx, tok, lt, net["subnet"], MinSize=0, MaxSize=1, DesiredCapacity=1)
    g = _group(ctx, name)
    caps = (g["MinSize"], g["MaxSize"], g["DesiredCapacity"])
    assert caps == (0, 1, 1), f"the accepted create read back {caps!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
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
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete in an on_cleanup slot: retry the named transient refusals (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise everything else."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            raise AssertionError(f"{what}: {code}: {exc}") from exc


def _delete_group_if_present(ctx, name: str) -> None:
    """Delete `name` if it exists; a no-op when the rejected create left nothing behind."""
    asg = ctx.client("autoscaling")
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    _teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
              f"asg {name}", retry_codes=("ScalingActivityInProgress", "ResourceInUse"),
              gone_codes=("ValidationError",))
    _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
          lambda g: g == [], timeout_s=600.0, interval_s=10.0, description=f"asg {name} gone")


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


VPC_CIDR = "172.25.0.0/16"
SUBNET_CIDR = "172.25.0.0/23"


def _network(ctx, tok: str) -> dict:
    """A fresh VPC and one /23 subnet in an AZ that offers t3.micro; no IGW, no NAT needed."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidVpcID.NotFound",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc} available")
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    azs = sorted(o["Location"] for o in offers)
    assert azs, f"no AZ in {ctx.region!r} offers t3.micro: {offers!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=azs[0],
                               TagSpecifications=_tag_spec("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidSubnetID.NotFound",)))
    return {"vpc": vpc, "subnet": subnet, "az": azs[0]}


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with NO ingress rule: nothing here needs inbound traffic."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=name, Description="sim2real asg capacity bound helper sg",
                                   VpcId=vpc, TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidGroup.NotFound",)))
    return sg


def _ami(ctx) -> str:
    name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    return ctx.client("ssm").get_parameter(Name=name)["Parameter"]["Value"]


def _launch_template(ctx, name: str, sg: str) -> str:
    ec2 = ctx.client("ec2")
    data = {"ImageId": _ami(ctx), "InstanceType": "t3.micro", "SecurityGroupIds": [sg],
            "MetadataOptions": {"HttpTokens": "required"}}
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}",
                                     gone_codes=("InvalidLaunchTemplateId.NotFound",)))
    return lt_id


def _asg(ctx, name: str, lt_id: str, subnet: str, **kw) -> str:
    """An ASG on the launch template's $Latest version. Its delete is registered BEFORE the create
    and waits until the group is gone, so the instance's ENI is released before the SG/subnet
    deletes that LIFO runs next."""
    asg = ctx.client("autoscaling")

    def _delete() -> None:
        _teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
                  f"asg {name}", retry_codes=("ScalingActivityInProgress", "ResourceInUse"),
                  gone_codes=("ValidationError",))
        _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
              lambda g: g == [], timeout_s=600.0, interval_s=10.0, description=f"asg {name} gone")

    ctx.on_cleanup(_delete)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, VPCZoneIdentifier=subnet,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"}, **kw)
    return name


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
