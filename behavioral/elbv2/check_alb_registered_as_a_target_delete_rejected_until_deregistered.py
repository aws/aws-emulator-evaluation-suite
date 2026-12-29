"""alb-registered-as-a-target-delete-rejected-until-deregistered."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-registered-as-a-target-delete-rejected-until-deregistered"
GROUP = "target-registration"
SERVICES = ["elbv2"]

# The load balancer provisions and its target registration settles before the delete is retried.
_BUDGET_S = 1200
_CIDR = "10.91.0.0/16"
_PORT = 8080
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(pattern, value, what):
    """``value`` when it fully matches ``pattern``; otherwise raise naming its length only."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form ({len(str(value))} characters)"
    )
    return value


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until(ctx, read, done, what, cap_s):
    """Read until ``done(value)``; raise naming the last value at the deadline."""
    left = ctx.time_left()
    left = _BUDGET_S if left is None else left
    deadline = time.monotonic() + min(cap_s, max(5.0, left - 30.0))
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _delete_and_wait(elb, arn):
    elb.delete_load_balancer(LoadBalancerArn=arn)
    end = time.monotonic() + 300
    while time.monotonic() < end:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError("the load balancer still describes 300 s after its delete")


def _vpc(ctx, ec2):
    """A VPC of the check's own with one subnet in each of two zones and a listener group."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": _TAGS}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    _shaped(r"vpc-[0-9a-f]{8,17}", vpc, "the VPC id")
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"only {len(zones)} available zone(s): {zones!r}"
    subnet_ids = []
    for idx, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.91.{16 * idx}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sn: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnet_ids.append(_shaped(r"subnet-[0-9a-f]{8,17}", sn, "a subnet id"))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-lbgrp-"),
        Description="sim2real load balancer group with no inbound rule",
        VpcId=vpc,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    _shaped(r"sg-[0-9a-f]{8,17}", group, "the security group id")
    return vpc, subnet_ids, group


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Application Load Balancer registered in an alb-type target group cannot be deleted; once
    it is deregistered, the same delete succeeds and the load balancer is gone.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/application-load-balancer-target.html
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    vpc, subnet_ids, group = _vpc(ctx, ec2)

    name = ctx.unique_name("sim2real-tgtalb-")[:32].rstrip("-")
    lb_arn = elb.create_load_balancer(
        Name=name,
        Type="application",
        Scheme="internal",
        Subnets=subnet_ids,
        SecurityGroups=[group],
        Tags=_TAGS,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_and_wait(elb, lb_arn), "LoadBalancerNotFound"), holds_earlier=True
    )
    prefix = rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    _shaped(
        prefix + rf"loadbalancer/app/{re.escape(name)}/[0-9a-f]{{16}}",
        lb_arn,
        "the load balancer ARN",
    )
    lb_id = lb_arn.rsplit("/", 1)[1]
    state = _until(
        ctx,
        lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"][
            "Code"
        ],
        lambda status: status in ("active", "failed"),
        "the load balancer becoming active",
        900,
    )
    assert state == "active", f"the load balancer settled in {state!r}, expected 'active'"
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn,
        Protocol="HTTP",
        Port=_PORT,
        DefaultActions=[
            {
                "Type": "fixed-response",
                "FixedResponseConfig": {"StatusCode": "204", "ContentType": "text/plain"},
            }
        ],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    _shaped(
        prefix + rf"listener/app/{re.escape(name)}/{lb_id}/[0-9a-f]{{16}}",
        listener,
        "the listener ARN",
    )

    group_name = ctx.unique_name("sim2real-albtype-")[:32].rstrip("-")
    group_arn = elb.create_target_group(
        Name=group_name,
        Protocol="TCP",
        Port=_PORT,
        VpcId=vpc,
        TargetType="alb",
        Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: elb.delete_target_group(TargetGroupArn=group_arn), "TargetGroupNotFound")
    )
    _shaped(
        prefix + rf"targetgroup/{re.escape(group_name)}/[0-9a-f]{{16}}",
        group_arn,
        "the target group ARN",
    )
    elb.register_targets(TargetGroupArn=group_arn, Targets=[{"Id": lb_arn, "Port": _PORT}])
    ctx.on_cleanup(
        _teardown(
            lambda: elb.deregister_targets(TargetGroupArn=group_arn, Targets=[{"Id": lb_arn}]),
            "TargetGroupNotFound",
        )
    )

    def _registered():
        descs = elb.describe_target_health(TargetGroupArn=group_arn)["TargetHealthDescriptions"]
        return [d["Target"]["Id"] for d in descs]

    seen = _until(ctx, _registered, lambda ids: ids == [lb_arn], "the registration listing", 120)
    assert seen == [lb_arn], f"{len(seen)} target(s) listed, expected the one load balancer"

    got = _refusal(lambda: elb.delete_load_balancer(LoadBalancerArn=lb_arn))
    assert got == (
        "ResourceInUse",
        f"You cannot delete '{lb_arn}' since it is registered as a target of one or more "
        "target groups. To delete this target, you must first deregister it from all target groups.",
    ), f"deleting a registered ALB was refused as {got!r}"

    after = elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
    assert after["State"]["Code"] == "active", (
        f"the refused delete left the load balancer {after['State']!r}"
    )
    still = elb.describe_listeners(LoadBalancerArn=lb_arn)["Listeners"]
    assert [x["ListenerArn"] for x in still] == [listener], (
        f"the refused delete changed the listeners: {len(still)} listed"
    )

    elb.deregister_targets(TargetGroupArn=group_arn, Targets=[{"Id": lb_arn}])
    _until(ctx, _registered, lambda ids: ids == [], "the deregistration completing", 600)

    elb.delete_load_balancer(LoadBalancerArn=lb_arn)
    def _lookup():
        try:
            elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        return ("present", "")

    missing = _until(
        ctx,
        _lookup,
        lambda r: r[0] != "present",
        "the deleted load balancer disappearing",
        300,
    )
    assert missing == ("LoadBalancerNotFound", "One or more load balancers not found"), (
        f"reading the deleted load balancer gave {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
