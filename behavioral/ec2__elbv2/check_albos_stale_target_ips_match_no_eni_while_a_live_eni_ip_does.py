"""albos-stale-target-ips-match-no-eni-while-a-live-eni-ip-does."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-stale-target-ips-match-no-eni-while-a-live-eni-ip-does"
GROUP = "diagnosis"
SERVICES = ["ec2", "elbv2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeNetworkInterfaces filtered on the registered target addresses finds nothing for the
    stale pair and exactly the live ENI for its address, in the same VPC and subnet; the live ENI
    is the control that makes the empty answer meaningful.
    """
    vpc, subnets = _network(ctx)
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    live_ip = "10.80.8.50"
    eni = ec2.create_network_interface(SubnetId=subnets[1], PrivateIpAddress=live_ip,
                                       Description=f"{CHECK} live",
                                       TagSpecifications=_tag_spec("network-interface", CHECK)
                                       )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                                     f"eni {eni}", ("InvalidNetworkInterfaceID.NotFound",)))
    arn = _target_group(ctx, vpc, "/_cluster/health")["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": ip, "Port": 443}
                                                      for ip in (*_STALE_IPS, live_ip)])
    registered = sorted(_health(elb, arn))
    assert registered == sorted((*_STALE_IPS, live_ip)), f"registered targets are {registered!r}"

    def attached(ips):
        found = ec2.describe_network_interfaces(Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "addresses.private-ip-address", "Values": list(ips)}])["NetworkInterfaces"]
        return sorted((n["NetworkInterfaceId"], n["PrivateIpAddress"], n["SubnetId"]) for n in found)

    assert attached([live_ip]) == [(eni, live_ip, subnets[1])], (
        f"the live address should resolve to exactly {eni!r} in {subnets[1]!r}, got {attached([live_ip])!r}"
    )
    assert attached(_STALE_IPS) == [], (
        f"no ENI holds the stale addresses {_STALE_IPS!r}, yet the filter returned {attached(_STALE_IPS)!r}"
    )
    assert attached(registered) == [(eni, live_ip, subnets[1])], (
        f"of the registered targets {registered!r} only {live_ip!r} is backed by an ENI, "
        f"the join returned {attached(registered)!r}"
    )


#: Stale addresses pinned into both target groups: a domain's ENIs before a blue/green
#: deployment rotated them. Inside the VPC CIDR, attached to nothing.
_STALE_IPS = ("10.80.4.37", "10.80.8.112")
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
    """Own VPC with the /22 subnets; never the default VPC. No NAT, no IGW: the estate is
    internal, and nothing here needs egress."""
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
    """An IP-type HTTPS:443 target group with the health check on `path`. A group the deleted
    ALB's listener routed to can refuse DeleteTargetGroup with ResourceInUse for more than 5 min
    after DescribeLoadBalancers stops answering, hence the long retry."""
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
