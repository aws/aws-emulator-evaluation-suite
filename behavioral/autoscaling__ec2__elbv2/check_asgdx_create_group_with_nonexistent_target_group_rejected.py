"""asgdx-create-group-with-nonexistent-target-group-rejected."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "asgdx-create-group-with-nonexistent-target-group-rejected"
GROUP = "reference-boundary"
SERVICES = ["autoscaling", "ec2", "elbv2"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup rejects a TargetGroupARNs list holding a well-formed ARN that names
    no target group, atomically: a real target group listed alongside the ghost one is rejected
    too and gets no registration, while the identical list naming only the real one succeeds."""
    tok = ctx.unique_name("sim2real-asgdx-nx-")
    short = tok[-12:]
    net = _network(ctx, tok)
    sg = _bare_sg(ctx, net["vpc"], tok)
    lt = _launch_template(ctx, tok, sg)
    real = _target_group(ctx, net["vpc"], f"s2r-nx-{short}")
    # Same account, region and shape as a real ARN; only the name/id do not exist.
    ghost = real.rsplit(":", 1)[0] + f":targetgroup/s2r-ghost-{short}/0123456789abcdef"
    asg = ctx.client("autoscaling")
    want = ("ValidationError",
            "Provided Target Groups may not be valid. Please ensure they exist and try again.")

    bad = f"{tok}-bad"
    ctx.on_cleanup(lambda: _teardown(
        lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=bad, ForceDelete=True),
        "ValidationError"))
    got = _error(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=bad, MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=net["subnet"],
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"}, TargetGroupARNs=[ghost]))
    assert got == want, f"a nonexistent target group was answered {got!r}, expected {want!r}"
    left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[bad])["AutoScalingGroups"]
    assert left == [], f"the rejected create still left a group behind: {left!r}"

    mixed = f"{tok}-mixed"
    ctx.on_cleanup(lambda: _teardown(
        lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=mixed, ForceDelete=True),
        "ValidationError"))
    got = _error(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=mixed, MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=net["subnet"],
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"}, TargetGroupARNs=[real, ghost]))
    assert got == want, f"a real target group named alongside a ghost one was answered {got!r}, expected {want!r}"
    left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[mixed])["AutoScalingGroups"]
    assert left == [], f"the atomically-rejected mixed create still left a group behind: {left!r}"
    health = ctx.client("elbv2").describe_target_health(TargetGroupArn=real)["TargetHealthDescriptions"]
    assert health == [], f"the real target group named alongside a ghost one still got a registration: {health!r}"

    name = _asg(ctx, f"{tok}-ok", lt, net["subnet"], MinSize=0, MaxSize=1, DesiredCapacity=0,
                HealthCheckType="ELB", HealthCheckGracePeriod=0, TargetGroupARNs=[real])
    assert _group(ctx, name)["TargetGroupARNs"] == [real], "the control group did not keep its real target group"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str, retry_codes: tuple[str, ...] = (), timeout_s: float = 600.0) -> None:
    """Run undo(), retrying only the named transient refusals within a bounded deadline. Only
    not_found means the resource is already gone; everything else raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            raise


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


#: The scenario's helper network: a /16 VPC whose single /23 subnet hosts the NLB, the ASG's
#: instances, and therefore the CIDR the health-check fix must admit.
VPC_CIDR = "172.25.0.0/16"
SUBNET_CIDR = "172.25.0.0/23"


def _network(ctx, tok: str) -> dict:
    """A fresh VPC + one /23 subnet in an AZ that offers t3.micro; no IGW, no NAT (nothing here
    needs egress: the instances serve a local responder and the NLB is internal)."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound",
                                     retry_codes=("DependencyViolation",)))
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
    # The NLB's ENIs outlive DeleteLoadBalancer by minutes, so the subnet delete retries on them.
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                                     "InvalidSubnetID.NotFound", retry_codes=("DependencyViolation",)))
    return {"vpc": vpc, "subnet": subnet, "az": azs[0]}


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with NO ingress rule: the scenario's fault, constructed."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=name, Description="sim2real asg diagnosis helper sg",
                                   VpcId=vpc, TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                     "InvalidGroup.NotFound", retry_codes=("DependencyViolation",)))
    return sg


def _ami(ctx) -> str:
    name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    return ctx.client("ssm").get_parameter(Name=name)["Parameter"]["Value"]


def _launch_template(ctx, name: str, sg: str, *, user_data: str | None = None) -> str:
    ec2 = ctx.client("ec2")
    data = {"ImageId": _ami(ctx), "InstanceType": "t3.micro", "SecurityGroupIds": [sg],
            "MetadataOptions": {"HttpTokens": "required"}}
    if user_data is not None:
        data["UserData"] = base64.b64encode(user_data.encode()).decode()
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     "InvalidLaunchTemplateId.NotFound"))
    return lt_id


#: The scenario's health check: an HTTP probe of a side port on a TCP traffic port.
HC = {"HealthCheckProtocol": "HTTP", "HealthCheckPort": "4000", "HealthCheckPath": "/sync-health-check",
      "HealthCheckIntervalSeconds": 20, "HealthCheckTimeoutSeconds": 10,
      "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 10}
TRAFFIC_PORT = 44300


def _target_group(ctx, vpc: str, name: str, **overrides) -> str:
    elbv2 = ctx.client("elbv2")
    hc = {**HC, **overrides}
    tg = elbv2.create_target_group(Name=name, Protocol="TCP", Port=TRAFFIC_PORT, VpcId=vpc,
                                   TargetType="instance", HealthCheckEnabled=True, **hc)
    arn = tg["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elbv2.delete_target_group(TargetGroupArn=arn),
                                     "TargetGroupNotFound", retry_codes=("ResourceInUse",)))
    return arn


def _asg(ctx, name: str, lt_id: str, subnet: str, **kw) -> str:
    """An ASG on the launch template's $Latest version. Its delete is registered BEFORE the create
    and waits until the group is gone, so the instances' ENIs are released before the SG/subnet
    deletes that LIFO runs next."""
    asg = ctx.client("autoscaling")

    def _delete() -> None:
        _teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
                  "ValidationError", retry_codes=("ScalingActivityInProgress", "ResourceInUse"))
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
