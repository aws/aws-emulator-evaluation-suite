"""nlb-failed-target-holds-unhealthy-draining-and-recovers-to-healthy."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nlb-failed-target-holds-unhealthy-draining-and-recovers-to-healthy"
GROUP = "target-health"
SERVICES = ["elbv2"]

_SLOW_DOWN = ("Throttling", "ThrottlingException", "RequestLimitExceeded")
_GRACE_S = 3600
_CIDR = "10.84.0.0/16"
_HOLD_READS = 12


def _paced(fn):
    """Call ``fn``; a throttle is retried a few times with backoff, anything else raises."""
    pause = 1.0
    for attempt in range(7):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SLOW_DOWN or attempt == 6:
                raise
            time.sleep(pause)
            pause *= 2


def _gone(undo, *missing):
    """A teardown running ``undo()``; only the resource's own not-found codes count as done."""

    def run() -> None:
        try:
            _paced(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run


def _shaped(value, pattern, what):
    """``value`` when it fully matches ``pattern``; otherwise raise naming its kind."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} did not have its documented form: {value!r}"
    )
    return value


def _elb_arn(ctx, rest):
    """The pattern of an Elastic Load Balancing ARN in the run's Region and account."""
    return rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{rest}"


def _cap(ctx, want):
    """``want`` seconds, shortened to what the check's budget still leaves."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _until(read, ok, *, what, budget_s):
    """Read until ``ok(value)``; raise with the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.4, 10.0)


def _drop_balancer(elb, arn):
    """Delete a load balancer and wait until DescribeLoadBalancers stops finding it."""
    _gone(lambda: elb.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")()
    stop = time.monotonic() + 240
    while True:
        try:
            _paced(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("a deleted load balancer was still described after 240s")
        time.sleep(2)


def _build_network(ctx, ec2, label):
    """A VPC of the check's own with two subnets in distinct zones and a group for the ALB."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"need two available zones, the Region offers {zones!r}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": label}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    _shaped(vpc, r"vpc-[0-9a-f]+", "the VPC id")
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.84.{i * 16}.0/20", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_gone(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        _shaped(sid, r"subnet-[0-9a-f]+", "a subnet id")
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-uhd-alb-"), Description="sim2real ALB behind an NLB",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_gone(lambda g=sg: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    _shaped(sg, r"sg-[0-9a-f]+", "the security group id")
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                        "IpRanges": [{"CidrIp": _CIDR}]}],
    )
    return vpc, subnets, sg


def _answer(code):
    return [{"Type": "fixed-response",
             "FixedResponseConfig": {"StatusCode": code, "ContentType": "text/plain",
                                     "MessageBody": "health"}}]


def _alb_node_ip(ec2, vpc, alb):
    """A private address of one of the ALB's own network interfaces in the check's VPC."""
    marker = "ELB app/" + alb.split(":loadbalancer/app/", 1)[1]
    enis = ec2.describe_network_interfaces(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "description", "Values": [marker]},
    ])["NetworkInterfaces"]
    assert enis, "the active ALB has no network interface in the check's VPC"
    ip = sorted(e["PrivateIpAddress"] for e in enis)[0]
    assert ipaddress.ip_address(ip) in ipaddress.ip_network(_CIDR), (
        f"the ALB's node address {ip!r} is outside the VPC range {_CIDR}"
    )
    return ip


def _health(elb, tg, ip):
    rows = _paced(lambda: elb.describe_target_health(
        TargetGroupArn=tg, Targets=[{"Id": ip, "Port": 80}]))["TargetHealthDescriptions"]
    assert len(rows) == 1, f"asked for one target's health, got {len(rows)} rows"
    return rows[0]["TargetHealth"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With connection termination off, a failing Network Load Balancer target holds unhealthy.draining
    with Target.FailedHealthChecks and a description, and turns healthy again once checks pass.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc, subnets, sg = _build_network(ctx, ec2, label)

    alb_name = ctx.unique_name("sim2real-uhd-a-")[:32].rstrip("-")
    alb = _paced(lambda: elb.create_load_balancer(
        Name=alb_name, Type="application", Scheme="internal", Subnets=subnets,
        SecurityGroups=[sg], Tags=label))["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=alb: _drop_balancer(elb, a), holds_earlier=True)
    _shaped(alb, _elb_arn(ctx, rf"loadbalancer/app/{re.escape(alb_name)}/[0-9a-f]+"),
            "the application load balancer ARN")

    nlb_name = ctx.unique_name("sim2real-uhd-n-")[:32].rstrip("-")
    nlb = _paced(lambda: elb.create_load_balancer(
        Name=nlb_name, Type="network", Scheme="internal", Subnets=subnets,
        Tags=label))["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=nlb: _drop_balancer(elb, a), holds_earlier=True)
    _shaped(nlb, _elb_arn(ctx, rf"loadbalancer/net/{re.escape(nlb_name)}/[0-9a-f]+"),
            "the network load balancer ARN")

    alb_listener = _paced(lambda: elb.create_listener(
        LoadBalancerArn=alb, Protocol="HTTP", Port=80, DefaultActions=_answer("200"),
        Tags=label))["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_gone(lambda a=alb_listener: elb.delete_listener(ListenerArn=a), "ListenerNotFound"))
    _shaped(alb_listener, _elb_arn(ctx, rf"listener/app/{re.escape(alb_name)}/[0-9a-f]+/[0-9a-f]+"),
            "the ALB listener ARN")

    tg_name = ctx.unique_name("sim2real-uhd-t-")[:32].rstrip("-")
    tg = _paced(lambda: elb.create_target_group(
        Name=tg_name, Protocol="TCP", Port=80, VpcId=vpc, TargetType="ip",
        HealthCheckProtocol="HTTP", HealthCheckPath="/", HealthCheckIntervalSeconds=10,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=label))["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_gone(lambda a=tg: elb.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound"))
    _shaped(tg, _elb_arn(ctx, rf"targetgroup/{re.escape(tg_name)}/[0-9a-f]+"), "the target group ARN")

    _paced(lambda: elb.modify_target_group_attributes(TargetGroupArn=tg, Attributes=[
        {"Key": "target_health_state.unhealthy.connection_termination.enabled", "Value": "false"},
        {"Key": "target_health_state.unhealthy.draining_interval_seconds", "Value": str(_GRACE_S)},
    ]))
    attrs = {a["Key"]: a["Value"] for a in _paced(
        lambda: elb.describe_target_group_attributes(TargetGroupArn=tg))["Attributes"]}
    assert attrs.get("target_health_state.unhealthy.connection_termination.enabled") == "false", (
        f"connection termination read back as {attrs.get('target_health_state.unhealthy.connection_termination.enabled')!r}"
    )
    assert attrs.get("target_health_state.unhealthy.draining_interval_seconds") == str(_GRACE_S), (
        f"draining interval read back as {attrs.get('target_health_state.unhealthy.draining_interval_seconds')!r}"
    )

    for arn in (alb, nlb):
        _until(
            lambda a=arn: _paced(lambda: elb.describe_load_balancers(
                LoadBalancerArns=[a]))["LoadBalancers"][0]["State"]["Code"],
            lambda code: code == "active",
            what="load balancer active", budget_s=_cap(ctx, 600),
        )

    node_ip = _alb_node_ip(ec2, vpc, alb)
    _paced(lambda: elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": node_ip, "Port": 80}]))
    ctx.on_cleanup(_gone(
        lambda: elb.deregister_targets(TargetGroupArn=tg, Targets=[{"Id": node_ip, "Port": 80}]),
        "TargetGroupNotFound", "InvalidTarget"))

    nlb_listener = _paced(lambda: elb.create_listener(
        LoadBalancerArn=nlb, Protocol="TCP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
        Tags=label))["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_gone(lambda a=nlb_listener: elb.delete_listener(ListenerArn=a), "ListenerNotFound"))
    _shaped(nlb_listener, _elb_arn(ctx, rf"listener/net/{re.escape(nlb_name)}/[0-9a-f]+/[0-9a-f]+"),
            "the NLB listener ARN")

    first = _until(lambda: _health(elb, tg, node_ip), lambda h: h.get("State") == "healthy",
                   what="the answering ALB address turning healthy", budget_s=_cap(ctx, 600))
    assert "Reason" not in first and "Description" not in first, (
        f"a healthy target carried a reason or description: {first!r}"
    )

    _paced(lambda: elb.modify_listener(ListenerArn=alb_listener, DefaultActions=_answer("503")))
    failing = _until(lambda: _health(elb, tg, node_ip), lambda h: h.get("State") in ("unhealthy.draining", "unhealthy"),
                     what="the failing target leaving healthy", budget_s=_cap(ctx, 400))
    assert failing.get("State") == "unhealthy.draining", (
        f"a failing target under a {_GRACE_S}s unhealthy draining interval reported {failing!r}"
    )
    assert failing.get("Reason") == "Target.FailedHealthChecks", (
        f"unhealthy.draining carried reason {failing.get('Reason')!r}"
    )
    assert failing.get("Description") == "Health checks failed", (
        f"unhealthy.draining carried description {failing.get('Description')!r}"
    )
    for _ in range(_HOLD_READS):
        time.sleep(2)
        again = _health(elb, tg, node_ip)
        assert again == failing, (
            f"inside its {_GRACE_S}s draining interval the failing target moved from {failing!r} to {again!r}"
        )

    _paced(lambda: elb.modify_listener(ListenerArn=alb_listener, DefaultActions=_answer("200")))
    back = _until(lambda: _health(elb, tg, node_ip), lambda h: h.get("State") == "healthy",
                  what="the repaired target turning healthy", budget_s=_cap(ctx, 400))
    assert back.get("State") == "healthy", (
        f"a target passing checks again inside its draining interval reported {back!r}"
    )
    assert "Reason" not in back and "Description" not in back, (
        f"the recovered healthy target carried a reason or description: {back!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
