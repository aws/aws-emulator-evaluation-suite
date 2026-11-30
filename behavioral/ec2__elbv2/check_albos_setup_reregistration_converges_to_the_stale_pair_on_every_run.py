"""albos-setup-reregistration-converges-to-the-stale-pair-on-every-run."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-setup-reregistration-converges-to-the-stale-pair-on-every-run"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "elbv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Resetting a target group (deregister whatever is registered, register the stale pair)
    converges to exactly that pair regardless of what was registered before, and repeating the
    reset reaches the identical state without leaving tombstones or doubling targets."""
    vpc, _subnets = _network(ctx)
    elb = ctx.client("elbv2")
    arn = _target_group(ctx, vpc, "/_cluster/health")["TargetGroupArn"]
    # what the stack registered before setup ran: two other in-VPC addresses
    elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": "10.80.9.10", "Port": 443},
                                                      {"Id": "10.80.13.10", "Port": 443}])

    def reset():
        current = [{"Id": d["Target"]["Id"], "Port": d["Target"]["Port"]} for d in
                   elb.describe_target_health(TargetGroupArn=arn)["TargetHealthDescriptions"]]
        if current:
            elb.deregister_targets(TargetGroupArn=arn, Targets=current)
        elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": ip, "Port": 443} for ip in _STALE_IPS])
        return _poll(lambda: sorted(_health(elb, arn)), lambda ips: ips == sorted(_STALE_IPS),
                     timeout_s=60, description="the target set converging to the stale pair")

    first = reset()
    second = reset()
    assert first == second == sorted(_STALE_IPS), (
        f"both resets should leave exactly {sorted(_STALE_IPS)!r}: first {first!r}, second {second!r}"
    )
    health = _health(elb, arn)
    assert health == {ip: ("unused", "Target.NotInUse") for ip in _STALE_IPS}, (
        f"after the rerun the unrouted pair should be unused, got {health!r}"
    )


#: The two addresses the check pins into both target groups: the domain's ENIs before a
#: blue/green deployment rotated them. Inside the VPC CIDR, attached to nothing.
_STALE_IPS = ("10.80.4.37", "10.80.8.112")
#: The target groups' health check.
_HEALTH = {
    "HealthCheckEnabled": True, "HealthCheckProtocol": "HTTPS", "HealthCheckPort": "443",
    "HealthCheckIntervalSeconds": 30, "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 3, "Matcher": {"HttpCode": "200,301,302"},
}
#: The subnets that hold the stale addresses: 10.80.4.37 in the second AZ's /22,
#: 10.80.8.112 in the first private /22. The ALB lands in the two private /22s.
_LAYOUT = (("10.80.4.0/22", 1), ("10.80.8.0/22", 0), ("10.80.12.0/22", 1))


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _teardown(fn, what, gone, timeout_s=600.0):
    """Retry ONE teardown while its dependency (an ENI the ALB or a domain is still releasing)
    refuses it; raises when the deadline passes, so the leak is reported."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(10)


def _tag_spec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx):
    """Own VPC holding the `_LAYOUT` /22s; never the default VPC. No NAT, no IGW:
    the estate is internal, and nothing here needs egress."""
    ec2 = ctx.client("ec2")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"an internal ALB needs two AZs, the region offers {azs!r}"
    name = ctx.unique_name("sim2real-albos-")
    vpc = ec2.create_vpc(CidrBlock="10.80.0.0/16", TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     ("InvalidVpcID.NotFound",)))
    subnets = []
    for cidr, i in _LAYOUT:
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=azs[i],
                                TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _teardown(lambda: ec2.delete_subnet(SubnetId=s), f"subnet {s}",
                                               ("InvalidSubnetID.NotFound",)))
        subnets.append(sid)
    return vpc, subnets


def _target_group(ctx, vpc, path, **extra):
    """An IP-type HTTPS:443 target group with the `_HEALTH` health check on `path`. Measured: a
    group the deleted ALB's listener routed to can refuse DeleteTargetGroup with ResourceInUse for
    more than 5 min after DescribeLoadBalancers stops answering, hence the long retry."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    tg = elb.create_target_group(Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip",
                                 HealthCheckPath=path, **_HEALTH, **extra,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", ("TargetGroupNotFound",), 900))
    return tg


def _health(elb, tg_arn):
    """{ip: (state, reason)} for every registered target."""
    return {d["Target"]["Id"]: (d["TargetHealth"]["State"], d["TargetHealth"].get("Reason"))
            for d in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
