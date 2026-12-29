"""nlb-alb-target-turns-healthy-without-a-reason-and-follows-the-alb-answer."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nlb-alb-target-turns-healthy-without-a-reason-and-follows-the-alb-answer"
GROUP = "target-health"
SERVICES = ["elbv2"]

# Two load balancers provision, then the target passes registration and health checks twice.
_BUDGET_S = 1500
_VPC_CIDR = "10.83.0.0/16"
_PORT = 80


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


def _left(ctx, margin=30.0):
    left = ctx.time_left()
    left = _BUDGET_S if left is None else left
    return max(5.0, left - margin)


def _poll(ctx, read, done, what, cap_s):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + min(cap_s, _left(ctx))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _shaped(pattern, value, what):
    """``value`` when it fully matches ``pattern``; otherwise raise naming its length only."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form ({len(str(value))} characters)"
    )
    return value


def _two_zones(ec2):
    zones = ec2.describe_availability_zones(
        Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ]
    )["AvailabilityZones"]
    names = sorted(z["ZoneName"] for z in zones)
    assert len(names) >= 2, f"the region offers {len(names)} available zone(s): {names!r}"
    return names[:2]


def _gone_lb(elb, arn):
    elb.delete_load_balancer(LoadBalancerArn=arn)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError("a deleted load balancer still describes after 300 s")


def _network(ctx, ec2):
    tag_spec = lambda kind: [{"ResourceType": kind, "Tags": _TAGS}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(r"vpc-[0-9a-f]{8,17}", vpc_id, "the VPC id")
    subnets = []
    for i, zone in enumerate(_two_zones(ec2)):
        sid = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.83.{i}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=tag_spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(_shaped(r"subnet-[0-9a-f]{8,17}", sid, "a subnet id"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-albsg-"),
        Description="sim2real listener reachable from inside the VPC",
        VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    _shaped(r"sg-[0-9a-f]{8,17}", sg, "the security group id")
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": _PORT,
                "ToPort": _PORT,
                "IpRanges": [{"CidrIp": _VPC_CIDR}],
            }
        ],
    )
    return vpc_id, subnets, sg


def _fixed(status):
    return [
        {
            "Type": "fixed-response",
            "FixedResponseConfig": {
                "StatusCode": str(status),
                "ContentType": "text/plain",
                "MessageBody": "answer",
            },
        }
    ]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Application Load Balancer registered with a Network Load Balancer target group turns
    healthy with no reason code, goes unhealthy while it answers 503 and healthy again on 200.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/application-load-balancer-target.html
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    vpc_id, subnets, sg = _network(ctx, ec2)

    prefix = rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    alb_name = ctx.unique_name("sim2real-alb-")[:32].rstrip("-")
    alb_arn = elb.create_load_balancer(
        Name=alb_name,
        Type="application",
        Scheme="internal",
        Subnets=subnets,
        SecurityGroups=[sg],
        Tags=_TAGS,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(
        _teardown(lambda: _gone_lb(elb, alb_arn), "LoadBalancerNotFound"), holds_earlier=True
    )
    _shaped(
        prefix + rf"loadbalancer/app/{re.escape(alb_name)}/[0-9a-f]{{16}}",
        alb_arn,
        "the Application Load Balancer ARN",
    )
    nlb_name = ctx.unique_name("sim2real-nlb-")[:32].rstrip("-")
    nlb_arn = elb.create_load_balancer(
        Name=nlb_name,
        Type="network",
        Scheme="internal",
        Subnets=subnets,
        Tags=_TAGS,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(
        _teardown(lambda: _gone_lb(elb, nlb_arn), "LoadBalancerNotFound"), holds_earlier=True
    )
    _shaped(
        prefix + rf"loadbalancer/net/{re.escape(nlb_name)}/[0-9a-f]{{16}}",
        nlb_arn,
        "the Network Load Balancer ARN",
    )

    for arn in (alb_arn, nlb_arn):
        state = _poll(
            ctx,
            lambda a=arn: elb.describe_load_balancers(LoadBalancerArns=[a])["LoadBalancers"][0][
                "State"
            ]["Code"],
            lambda status: status in ("active", "failed"),
            "the load balancer reaching active",
            900,
        )
        assert state == "active", f"a load balancer ended in state {state!r}, expected 'active'"

    alb_listener = elb.create_listener(
        LoadBalancerArn=alb_arn, Protocol="HTTP", Port=_PORT, DefaultActions=_fixed(200)
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(
        _teardown(lambda: elb.delete_listener(ListenerArn=alb_listener), "ListenerNotFound")
    )
    _shaped(
        prefix + rf"listener/app/{re.escape(alb_name)}/{alb_arn.rsplit('/', 1)[1]}/[0-9a-f]{{16}}",
        alb_listener,
        "the Application Load Balancer listener ARN",
    )

    tg_name = ctx.unique_name("sim2real-albtg-")[:32].rstrip("-")
    tg_arn = elb.create_target_group(
        Name=tg_name,
        Protocol="TCP",
        Port=_PORT,
        VpcId=vpc_id,
        TargetType="alb",
        HealthCheckProtocol="HTTP",
        HealthCheckPath="/",
        HealthCheckIntervalSeconds=10,
        HealthyThresholdCount=2,
        UnhealthyThresholdCount=2,
        Matcher={"HttpCode": "200"},
        Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn), "TargetGroupNotFound")
    )
    _shaped(
        prefix + rf"targetgroup/{re.escape(tg_name)}/[0-9a-f]{{16}}",
        tg_arn,
        "the target group ARN",
    )
    nlb_listener = elb.create_listener(
        LoadBalancerArn=nlb_arn,
        Protocol="TCP",
        Port=_PORT,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(
        _teardown(lambda: elb.delete_listener(ListenerArn=nlb_listener), "ListenerNotFound")
    )
    _shaped(
        prefix + rf"listener/net/{re.escape(nlb_name)}/{nlb_arn.rsplit('/', 1)[1]}/[0-9a-f]{{16}}",
        nlb_listener,
        "the Network Load Balancer listener ARN",
    )

    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": alb_arn, "Port": _PORT}])

    def _health():
        return elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]

    def _state_is(want):
        return lambda descs: len(descs) == 1 and descs[0]["TargetHealth"]["State"] == want

    first = _poll(ctx, _health, _state_is("healthy"), "the ALB target turning healthy", 900)[0]
    assert first["Target"]["Id"] == alb_arn, (
        f"the described target id has shape {first['Target']['Id'][:40]!r}..., not the ALB's ARN"
    )
    assert first["Target"].get("Port") == _PORT, f"target port {first['Target'].get('Port')!r}"
    assert set(first["TargetHealth"]) == {"State"}, (
        f"a healthy target carries more than its state: {first['TargetHealth']!r}"
    )

    elb.modify_listener(ListenerArn=alb_listener, DefaultActions=_fixed(503))
    down = _poll(ctx, _health, _state_is("unhealthy"), "the ALB target turning unhealthy", 600)[0]
    # A Network Load Balancer reports a failed HTTP check without the response code.
    assert down["TargetHealth"] == {
        "State": "unhealthy",
        "Reason": "Target.FailedHealthChecks",
        "Description": "Health checks failed",
    }, f"an ALB answering 503 to a 200 matcher reads {down['TargetHealth']!r}"

    elb.modify_listener(ListenerArn=alb_listener, DefaultActions=_fixed(200))
    back = _poll(ctx, _health, _state_is("healthy"), "the ALB target turning healthy again", 600)[0]
    assert set(back["TargetHealth"]) == {"State"}, (
        f"a target healthy again still carries a reason: {back['TargetHealth']!r}"
    )
    assert back["Target"]["Id"] == alb_arn, "the recovered target is no longer the registered ALB"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
