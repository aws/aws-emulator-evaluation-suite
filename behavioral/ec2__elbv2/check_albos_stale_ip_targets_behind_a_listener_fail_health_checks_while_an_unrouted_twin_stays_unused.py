"""albos-stale-ip-targets-behind-a-listener-fail-health-checks-while-an-unrouted-twin-stays-unused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-stale-ip-targets-behind-a-listener-fail-health-checks-while-an-unrouted-twin-stays-unused"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "elbv2"]


@tags("axis:negative-delivery", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once an internal ALB routes to them, by default action and by path rule, both groups' stale
    IP targets fail every health check and settle unhealthy, while a twin group holding the same
    addresses that no listener references stays unused/Target.NotInUse at the same moment.
    """
    vpc, subnets = _network(ctx)
    sg = _security_group(ctx, vpc)  # before the groups: LIFO frees groups, then the SG
    elb = ctx.client("elbv2")
    dash = _target_group(ctx, vpc, "/_cluster/health")["TargetGroupArn"]
    api = _target_group(ctx, vpc, "/")["TargetGroupArn"]
    twin = _target_group(ctx, vpc, "/_cluster/health")["TargetGroupArn"]
    lb = _load_balancer(ctx, subnets[1:], sg)
    for arn in (dash, api, twin):
        elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": ip, "Port": 443} for ip in _STALE_IPS])
    listener = elb.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Port=80, Protocol="HTTP",
                                   DefaultActions=_forward(dash))["Listeners"][0]["ListenerArn"]
    elb.create_rule(ListenerArn=listener, Priority=10, Actions=_forward(api),
                    Conditions=[{"Field": "path-pattern", "Values": ["/_cat/*", "/_cluster/*", "/_nodes/*"]}])
    state = _poll(lambda: elb.describe_load_balancers(LoadBalancerArns=[lb["LoadBalancerArn"]])
                  ["LoadBalancers"][0]["State"]["Code"], lambda s: s != "provisioning",
                  timeout_s=_LB_DEADLINE_S, interval_s=10, description="the ALB leaving provisioning")
    assert state == "active", f"the ALB should become active, it is {state!r}"
    settled = _poll(lambda: (_health(elb, dash), _health(elb, api)),
                    lambda h: all(s != "initial" for g in h for s, _r in g.values()),
                    timeout_s=_LB_DEADLINE_S, interval_s=10,
                    description="the routed targets leaving the initial state")
    # The STATE is the durable verdict. The reason is not: measured on one ALB, the same stale
    # address read Target.Timeout in one group and Target.FailedHealthChecks in the other.
    states = tuple({ip: s for ip, (s, _r) in g.items()} for g in settled)
    failed = {ip: "unhealthy" for ip in _STALE_IPS}
    assert states == (failed, failed), (
        f"every routed stale target should be unhealthy, got dashboards {settled[0]!r}, api {settled[1]!r}"
    )
    assert _health(elb, twin) == {ip: ("unused", "Target.NotInUse") for ip in _STALE_IPS}, (
        f"the unrouted twin holding the same addresses must stay unused, got {_health(elb, twin)!r}"
    )


#: The ALB's provisioning and the first three failed health checks. Declared over 300 s so
#: the suite budget lifts; it is a ceiling to fail at, never an asserted latency.
_LB_DEADLINE_S = 600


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
    refuses it; raises once the dependency has not cleared by the deadline."""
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
                raise AssertionError(f"{what}: {code} still blocking after {timeout_s}s: {exc}") from exc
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


def _security_group(ctx, vpc):
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-albos-sg-")
    sg = ec2.create_security_group(GroupName=name, Description="internal ALB", VpcId=vpc,
                                   TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}",
                                     ("InvalidGroup.NotFound",)))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": "10.80.0.0/16", "Description": "HTTP from the VPC"}]}])
    return sg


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


def _load_balancer(ctx, subnets, sg):
    """An internal ALB across the two private /22s. Its delete is polled to absence, so the SG
    and subnet teardowns registered before it run against released ENIs."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
                                  Type="application", IpAddressType="ipv4",
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _drop():
        elb.delete_load_balancer(LoadBalancerArn=arn)
        _poll(lambda: _code(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])),
              lambda c: c == "LoadBalancerNotFound", timeout_s=300, interval_s=5,
              description=f"load balancer {arn} deleted")

    ctx.on_cleanup(_drop)
    return lb


def _forward(arn):
    return [{"Type": "forward", "TargetGroupArn": arn}]


def _health(elb, tg_arn):
    """{ip: (state, reason)} for every registered target."""
    return {d["Target"]["Id"]: (d["TargetHealth"]["State"], d["TargetHealth"].get("Reason"))
            for d in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
