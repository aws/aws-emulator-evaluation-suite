"""target-tracking-resource-label-requires-an-attached-target-group."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-tracking-resource-label-requires-an-attached-target-group"
GROUP = "scaling-policy"
SERVICES = ['autoscaling', 'ec2', 'elbv2']
_UNATTACHED_RESOURCE_LABEL = ("ValidationError", "Target group not attached to the Auto Scaling group")
_TARGET_GROUP_NOT_YET_USABLE = ("ValidationError",
                                 "Provided Target Groups may not be valid. Please ensure they exist and try again.")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ALBRequestCountPerTarget with a ResourceLabel naming a target group the group does not have
    attached is refused; after attaching it the identical request is accepted.
    """
    zones = _zones(ctx, 2)
    vpc = _vpc(ctx, "10.91.0.0/16")
    sub_a = _subnet(ctx, vpc, "10.91.1.0/24", zones[0])
    sub_b = _subnet(ctx, vpc, "10.91.2.0/24", zones[1])
    asg = ctx.client("autoscaling")
    elb = ctx.client("elbv2")
    lt = _launch_template(ctx, {"ImageId": _AL2023, "InstanceType": "t3.micro"})
    lb = elb.create_load_balancer(Name=ctx.unique_name("s2r-asgbb-")[:32], Subnets=[sub_a, sub_b],
                                  Scheme="internal", Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_lb(ctx, lb, vpc))
    tg = elb.create_target_group(Name=ctx.unique_name("s2r-asgbb-")[:32], Protocol="HTTP", Port=80,
                                 VpcId=vpc, TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: elb.delete_target_group(TargetGroupArn=tg)))
    listener = elb.create_listener(LoadBalancerArn=lb, Protocol="HTTP", Port=80,
                                   DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])
    listener_arn = listener["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: elb.delete_listener(ListenerArn=listener_arn)))
    name = _create_asg(ctx, AutoScalingGroupName=ctx.unique_name("sim2real-asgbb-"), MinSize=0,
                       MaxSize=2, LaunchTemplate={"LaunchTemplateId": lt["id"]},
                       VPCZoneIdentifier=f"{sub_a},{sub_b}")
    label = lb.split(":loadbalancer/")[1] + "/" + tg.split(":")[-1]
    request = dict(AutoScalingGroupName=name, PolicyName="requests-per-target",
                   PolicyType="TargetTrackingScaling",
                   TargetTrackingConfiguration={"TargetValue": 100.0, "PredefinedMetricSpecification": {
                       "PredefinedMetricType": "ALBRequestCountPerTarget", "ResourceLabel": label}})
    expect_error(lambda: asg.put_scaling_policy(**request), *_UNATTACHED_RESOURCE_LABEL)
    listed = asg.describe_policies(AutoScalingGroupName=name)["ScalingPolicies"]
    assert listed == [], f"the refused policy is listed: {listed!r}"
    asg.attach_load_balancer_target_groups(AutoScalingGroupName=name, TargetGroupARNs=[tg])
    _put_scaling_policy_with_retry(ctx, asg, request)
    listed = [p["PolicyName"] for p in asg.describe_policies(AutoScalingGroupName=name)["ScalingPolicies"]]
    assert listed == ["requests-per-target"], f"after attaching, the policy lists as {listed!r}"


def _put_scaling_policy_with_retry(ctx, asg, request: dict, *, timeout_s: float = 60.0,
                                    interval_s: float = 3.0) -> None:
    """Retries PutScalingPolicy to absorb the target group's attachment propagation lag."""
    deadline = time.monotonic() + min(timeout_s, ctx.time_left() or timeout_s)
    while True:
        try:
            asg.put_scaling_policy(**request)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != _TARGET_GROUP_NOT_YET_USABLE or \
                    time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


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


def expect_error(fn, code: str, message: str) -> None:
    """Assert fn() raises exactly (code, message); raises if it succeeds instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message", ""))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected the call to be rejected with {(code, message)!r}, but it SUCCEEDED: {result!r}")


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


def _delete_lb(ctx, lb: str, vpc: str) -> None:
    """Delete the load balancer, wait until it is gone, then until its ENIs leave the VPC."""
    elb = ctx.client("elbv2")
    _quiet(lambda: elb.delete_load_balancer(LoadBalancerArn=lb))
    elb.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    ec2 = ctx.client("ec2")
    _poll(lambda: ec2.describe_network_interfaces(Filters=[
              {"Name": "vpc-id", "Values": [vpc]},
              {"Name": "description", "Values": ["ELB app/*"]}])["NetworkInterfaces"],
          lambda enis: not enis, timeout_s=600.0, interval_s=5.0,
          description=f"load balancer network interfaces gone from {vpc}")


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


_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
