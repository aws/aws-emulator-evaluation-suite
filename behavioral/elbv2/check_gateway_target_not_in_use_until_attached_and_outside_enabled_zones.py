"""gateway-target-not-in-use-until-attached-and-outside-enabled-zones."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-not-in-use-until-attached-and-outside-enabled-zones"
GROUP = "target-health"
SERVICES = ["elbv2"]

# The gateway load balancer provisions, then the in-zone target fails its health checks.
_BUDGET_S = 1200
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_BLOCK = "10.77.0.0/16"
# One address in each subnet; nothing answers at either.
_IN_ZONE = "10.77.0.10"
_OFF_ZONE = "10.77.1.10"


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


def _wait_for(ctx, read, ok, label, cap_s):
    """Poll ``read`` until ``ok`` holds, raising with the last value once the cap passes."""
    budget = ctx.time_left()
    budget = _BUDGET_S if budget is None else budget
    stop = time.monotonic() + min(cap_s, max(5.0, budget - 30.0))
    nap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: condition not reached; last read {value!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 1.5)


def _shaped(pattern, value, what):
    """``value`` when it fully matches ``pattern``; otherwise raise naming its length only."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form ({len(str(value))} characters)"
    )
    return value


def _remove_gateway(elb, arn):
    elb.delete_load_balancer(LoadBalancerArn=arn)
    stop = time.monotonic() + 300
    while time.monotonic() < stop:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError("the gateway load balancer still describes 300 s after its delete")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A GENEVE target group's targets read unused with Target.NotInUse until a gateway load
    balancer forwards to it, and afterwards only the target outside its enabled zone stays so.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/health-checks.html
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    spec = lambda kind: [{"ResourceType": kind, "Tags": _TAGS}]  # noqa: E731

    vpc = ec2.create_vpc(CidrBlock=_BLOCK, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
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
    assert len(zones) >= 2, f"{len(zones)} available zone(s) in the region: {zones!r}"
    subnets = []
    for n, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.77.{n}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(_shaped(r"subnet-[0-9a-f]{8,17}", sid, "a subnet id"))

    prefix = rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    tg_name = ctx.unique_name("sim2real-genv-")[:32].rstrip("-")
    tg = elb.create_target_group(
        Name=tg_name,
        Protocol="GENEVE",
        Port=6081,
        VpcId=vpc,
        TargetType="ip",
        HealthCheckProtocol="TCP",
        HealthCheckPort="80",
        HealthCheckIntervalSeconds=10,
        HealthyThresholdCount=2,
        UnhealthyThresholdCount=2,
        Tags=_TAGS,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: elb.delete_target_group(TargetGroupArn=tg), "TargetGroupNotFound")
    )
    _shaped(
        prefix + rf"targetgroup/{re.escape(tg_name)}/[0-9a-f]{{16,}}", tg, "the target group ARN"
    )
    elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": _IN_ZONE}, {"Id": _OFF_ZONE}])

    def _by_ip():
        descs = elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
        return {d["Target"]["Id"]: d for d in descs}

    unattached = _wait_for(
        ctx, _by_ip, lambda h: set(h) == {_IN_ZONE, _OFF_ZONE}, "both targets listed", 120
    )
    not_routed = {
        "State": "unused",
        "Reason": "Target.NotInUse",
        "Description": "Target group is not configured to receive traffic from the load balancer",
    }
    for ip in (_IN_ZONE, _OFF_ZONE):
        assert unattached[ip]["TargetHealth"] == not_routed, (
            f"a target of an unattached GENEVE group reads {unattached[ip]['TargetHealth']!r}"
        )

    gw_name = ctx.unique_name("sim2real-gwlb-")[:32].rstrip("-")
    gw_arn = elb.create_load_balancer(
        Name=gw_name,
        Type="gateway",
        Subnets=[subnets[0]],
        Tags=_TAGS,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(
        _teardown(lambda: _remove_gateway(elb, gw_arn), "LoadBalancerNotFound"), holds_earlier=True
    )
    _shaped(
        prefix + rf"loadbalancer/gwy/{re.escape(gw_name)}/[0-9a-f]{{16,}}",
        gw_arn,
        "the gateway load balancer ARN",
    )
    code = _wait_for(
        ctx,
        lambda: elb.describe_load_balancers(LoadBalancerArns=[gw_arn])["LoadBalancers"][0]["State"][
            "Code"
        ],
        lambda c: c in ("active", "failed"),
        "the gateway load balancer becoming active",
        900,
    )
    assert code == "active", f"the gateway load balancer settled in {code!r}"
    listener = elb.create_listener(
        LoadBalancerArn=gw_arn, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}]
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    _shaped(
        prefix + rf"listener/gwy/{re.escape(gw_name)}/{gw_arn.rsplit('/', 1)[1]}/[0-9a-f]{{16,}}",
        listener,
        "the gateway listener ARN",
    )

    attached = _wait_for(
        ctx,
        _by_ip,
        lambda h: h[_IN_ZONE]["TargetHealth"]["State"] == "unhealthy",
        "the in-zone target failing its health checks",
        600,
    )
    assert attached[_IN_ZONE]["TargetHealth"] == {
        "State": "unhealthy",
        "Reason": "Target.Timeout",
        "Description": "Connection to target timed out",
    }, (
        f"the silent in-zone target reads {attached[_IN_ZONE]['TargetHealth']!r}"
    )
    assert attached[_IN_ZONE]["Target"].get("AvailabilityZone") == zones[0], (
        f"the in-zone target reports zone {attached[_IN_ZONE]['Target'].get('AvailabilityZone')!r}"
    )
    assert attached[_OFF_ZONE]["TargetHealth"] == {
        "State": "unused",
        "Reason": "Target.NotInUse",
        "Description": "Target is in an Availability Zone that is not enabled for the load balancer",
    }, f"the target outside the enabled zone reads {attached[_OFF_ZONE]['TargetHealth']!r}"
    assert attached[_OFF_ZONE]["Target"].get("AvailabilityZone") == zones[1], (
        f"the off-zone target reports zone {attached[_OFF_ZONE]['Target'].get('AvailabilityZone')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
