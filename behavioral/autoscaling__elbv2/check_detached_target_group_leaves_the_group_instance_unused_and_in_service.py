"""detached-target-group-leaves-the-group-instance-unused-and-in-service."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detached-target-group-leaves-the-group-instance-unused-and-in-service"
GROUP = "deregistration"
SERVICES = ["autoscaling", "elbv2"]

_RUN_BUDGET_S = 1500
_INSTANCE_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_DRAIN_S = "15"
_REGISTERED = {"initial", "healthy", "unhealthy"}
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_busy(undo, busy: str, *gone: str, attempts: int = 10) -> None:
    """Run ``undo`` until it stops answering ``busy``, backing off; ``gone`` codes mean done."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code != busy or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)


def _until(ctx, read, ok, what: str, budget_s: float = _RUN_BUDGET_S, interval_s: float = 2.0):
    """Poll ``read()`` until ``ok`` holds, within the time left; raise naming the last value."""
    left = ctx.time_left()
    limit = min(budget_s, (left - 30) if left else budget_s)
    deadline = time.monotonic() + limit
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last observed {last!r}")
        time.sleep(interval_s)


def _zones_offering(ctx, net) -> list[str]:
    """The network's availability zones that offer the instance type, in order."""
    ec2 = ctx.client("ec2")
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offers}
    zones = [z for z in net.availability_zones if z in offered]
    assert len(zones) >= 2, f"{_INSTANCE_TYPE} is offered in {zones!r} of the network's zones"
    return zones[:2]


def _load_balanced_target_group(ctx, net, subnets: list[str], sg: str) -> str:
    """An internal ALB whose HTTP listener forwards to an instance target group; returns its ARN."""
    elb = ctx.client("elbv2")
    lb_arn = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-dereg-"),
        Subnets=subnets,
        SecurityGroups=[sg],
        Scheme="internal",
        Type="application",
        Tags=_TAGS,
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def _delete_lb() -> None:
        elb.delete_load_balancer(LoadBalancerArn=lb_arn)
        elb.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )

    ctx.on_cleanup(_teardown(_delete_lb, "LoadBalancerNotFound"), holds_earlier=True)
    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-dereg-"),
        Protocol="HTTP",
        Port=80,
        VpcId=net.vpc_id,
        TargetType="instance",
        Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn,
        Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": _DRAIN_S}],
    )
    _until(
        ctx,
        lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"],
        lambda s: s["Code"] == "active",
        "the load balancer to become active",
    )
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
        Tags=_TAGS,
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener),
                             "ListenerNotFound"))
    return tg_arn


def _targets(elb, tg_arn: str) -> dict[str, dict]:
    """Every target the group reports, by instance id, with its health."""
    rows = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {r["Target"]["Id"]: r["TargetHealth"] for r in rows}


@tags("axis:happy-path", "cap:c4", "plane:control")
def run(ctx) -> None:
    """Detaching a target group from an Auto Scaling group deregisters its instance: the target
    ends unused (Target.NotRegistered) while the instance stays InService, and re-attaching
    registers it again.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-target-group-attributes.html#deregistration-delay
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/attach-load-balancer-asg.html
    """
    asg, ec2, elb = ctx.client("autoscaling"), ctx.client("ec2"), ctx.client("elbv2")
    net = ctx.network()
    zones = _zones_offering(ctx, net)
    subnets = [net.subnets[z] for z in zones]

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-dereg-sg-"),
        Description="sim2real load balancer and instance group",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: ec2.delete_security_group(GroupId=sg),
        "DependencyViolation", "InvalidGroup.NotFound",
    ))
    tg_arn = _load_balanced_target_group(ctx, net, subnets, sg)

    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-dereg-lt-")
    asg_tags = [{"ResourceType": t, "Tags": _TAGS} for t in ("instance", "volume")]
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": image,
            "InstanceType": _INSTANCE_TYPE,
            "SecurityGroupIds": [sg],
            "TagSpecifications": asg_tags,
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAGS}],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))

    group = ctx.unique_name("sim2real-dereg-asg-")
    source = {"Identifier": tg_arn, "Type": "elbv2"}
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=1,
        MaxSize=1,
        DesiredCapacity=1,
        VPCZoneIdentifier=",".join(subnets),
        TrafficSources=[source],
        Tags=[{**t, "PropagateAtLaunch": True} for t in _TAGS],
    )

    def _delete_group() -> None:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
        _until(
            ctx,
            lambda: asg.describe_auto_scaling_groups(
                AutoScalingGroupNames=[group])["AutoScalingGroups"],
            lambda g: not g,
            "the Auto Scaling group and its instance to be deleted",
            budget_s=600,
        )

    ctx.on_cleanup(_teardown(_delete_group, "ValidationError"), holds_earlier=True)

    def _in_service():
        g = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
        return [i for i in g[0]["Instances"] if i["LifecycleState"] == "InService"] if g else []

    instance_id = _until(ctx, _in_service, lambda xs: len(xs) == 1,
                         "one InService instance")[0]["InstanceId"]
    health = _until(ctx, lambda: _targets(elb, tg_arn).get(instance_id),
                    lambda h: h is not None and h["State"] in _REGISTERED,
                    "the group's instance to be registered with the target group")
    assert health["State"] in _REGISTERED, f"the registered target reads {health!r}"

    asg.detach_traffic_sources(AutoScalingGroupName=group, TrafficSources=[source])
    _until(
        ctx,
        lambda: asg.describe_traffic_sources(AutoScalingGroupName=group)["TrafficSources"],
        lambda s: all(x["Identifier"] != tg_arn for x in s),
        "the Auto Scaling group to stop listing the detached target group",
    )

    def _explicit():
        rows = elb.describe_target_health(
            TargetGroupArn=tg_arn, Targets=[{"Id": instance_id, "Port": 80}]
        )["TargetHealthDescriptions"]
        return rows[0]["TargetHealth"]

    ended = _until(ctx, _explicit, lambda h: h["State"] == "unused",
                   "the deregistered target to settle on unused")
    assert (ended["State"], ended.get("Reason")) == ("unused", "Target.NotRegistered"), (
        f"after the detach the instance target reads {ended!r}, expected unused with reason "
        "Target.NotRegistered"
    )
    listed = _until(ctx, lambda: _targets(elb, tg_arn), lambda t: instance_id not in t,
                    "the deregistered instance to leave the target list")
    assert instance_id not in listed, f"the target group still lists the instance: {listed!r}"

    still = _in_service()
    assert [i["InstanceId"] for i in still] == [instance_id], (
        f"the detach changed the group's InService instances to {len(still)} entries; "
        "it should keep the same one instance"
    )

    asg.attach_traffic_sources(AutoScalingGroupName=group, TrafficSources=[source])
    back = _until(ctx, lambda: _targets(elb, tg_arn).get(instance_id),
                  lambda h: h is not None and h["State"] in _REGISTERED,
                  "re-attaching to register the same instance again")
    assert back["State"] in _REGISTERED, f"after re-attaching, the target reads {back!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
