"""internal-scheme-and-vpc-filter-derive-the-one-internal-alb."""

from __future__ import annotations

import random
import time

from behavioral_harness import tags

CHECK = "internal-scheme-and-vpc-filter-derive-the-one-internal-alb"
GROUP = "derivation"
SERVICES = ["ec2", "elbv2"]


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """DescribeLoadBalancers reports VpcId and Scheme faithfully enough that filtering on
    VpcId == the domain's VPC AND Scheme == internal selects exactly one ALB out of three: an
    internet-facing twin in the same VPC and an internal twin in another VPC are both excluded."""
    tok = ctx.unique_name("sim2real-nb-")
    elb = ctx.client("elbv2")
    home = _vpc(ctx, f"{tok}-a", igw=True)
    other = _vpc(ctx, f"{tok}-b")
    want = _alb(ctx, f"{tok}-in", home, "internal")
    public = _alb(ctx, f"{tok}-pub", home, "internet-facing")
    decoy = _alb(ctx, f"{tok}-far", other, "internal")
    assert not public["DNSName"].startswith("internal-"), (
        f"an internet-facing ALB carries no internal- prefix, got {public['DNSName']!r}"
    )
    mine = {want["LoadBalancerArn"], public["LoadBalancerArn"], decoy["LoadBalancerArn"]}
    seen = []
    for page in elb.get_paginator("describe_load_balancers").paginate():
        seen.extend(lb for lb in page["LoadBalancers"] if lb["LoadBalancerArn"] in mine)
    assert len(seen) == 3, f"all three minted ALBs should be listed, found {[lb['LoadBalancerName'] for lb in seen]!r}"
    got = {lb["LoadBalancerName"]: (lb["VpcId"], lb["Scheme"]) for lb in seen}
    assert got == {f"{tok}-in": (home["vpc"], "internal"), f"{tok}-pub": (home["vpc"], "internet-facing"),
                   f"{tok}-far": (other["vpc"], "internal")}, f"the ALBs report {got!r}"
    picked = [lb["DNSName"] for lb in seen if lb["VpcId"] == home["vpc"] and lb["Scheme"] == "internal"]
    assert picked == [want["DNSName"]], (
        f"the filter should select exactly the internal ALB in {home['vpc']!r}, got {picked!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a loud failure if the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be REFUSED but it succeeded: {result!r}")


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": "api-and-observability"}]}]


def _retry_delete(fn, budget_s: float = 240) -> None:
    """A delete that may meet DependencyViolation while an ALB's ENIs are still being released."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code.endswith("NotFound"):
                return
            if code not in ("DependencyViolation", "ResourceInUse") or time.monotonic() > deadline:
                raise
            time.sleep(10)


def _vpc(ctx, tok: str, *, igw: bool = False) -> dict:
    """A fresh VPC with two subnets in two AZs and one security group -- a
    private tier, with no NAT. With igw=True an internet gateway is attached (still no route)."""
    ec2 = ctx.client("ec2")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"an ALB needs two AZs, the region offers {azs!r}"
    octet = random.randint(64, 250)
    cidr = f"10.{octet}.0.0/16"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnets = []
    for i, az in enumerate(azs[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.{octet}.{128 + 16 * i}.0/20", AvailabilityZone=az,
                                TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_delete(lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg = ec2.create_security_group(GroupName=f"{tok}-alb-sg", Description="sim2real ALB", VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=sg)))
    out = {"vpc": vpc, "cidr": cidr, "octet": octet, "subnets": subnets, "sg": sg, "azs": azs[:2]}
    if igw:
        gw = ec2.create_internet_gateway(TagSpecifications=_tagspec("internet-gateway", tok))
        gw_id = gw["InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_internet_gateway(InternetGatewayId=gw_id)))
        ec2.attach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc)
        ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.detach_internet_gateway(
            InternetGatewayId=gw_id, VpcId=vpc)))
        out["igw"] = gw_id
    return out


def _alb(ctx, name: str, net: dict, scheme: str) -> dict:
    """An application load balancer, its delete AND its ENI release registered at once (LIFO runs
    them before the subnet and security-group deletes registered earlier)."""
    elb = ctx.client("elbv2")
    lb = elb.create_load_balancer(Name=name, Subnets=net["subnets"], SecurityGroups=[net["sg"]],
                                  Scheme=scheme, Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _await_eni_release(ctx, net["vpc"], name))
    ctx.on_cleanup(lambda: _retry_delete(lambda: elb.delete_load_balancer(LoadBalancerArn=arn)))
    return lb


def _await_eni_release(ctx, vpc: str, name: str, budget_s: float = 240) -> None:
    """An ALB's ENIs (description `ELB app/<name>/...`) outlive DeleteLoadBalancer by minutes."""
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        enis = ec2.describe_network_interfaces(Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "description", "Values": [f"ELB app/{name}/*"]}])["NetworkInterfaces"]
        if not enis:
            return
        time.sleep(10)
    raise AssertionError(f"ENIs of ALB {name} in {vpc} not released within {budget_s}s")


def _ip_group(ctx, name: str, vpc: str) -> str:
    """The target group: HTTPS:443, IP targets, HTTPS health check on /."""
    elb = ctx.client("elbv2")
    tg = elb.create_target_group(
        Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip", HealthCheckEnabled=True,
        HealthCheckProtocol="HTTPS", HealthCheckPort="443", HealthCheckPath="/",
        HealthyThresholdCount=2, UnhealthyThresholdCount=5, Matcher={"HttpCode": "200,302"},
        Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: elb.delete_target_group(TargetGroupArn=arn)))
    return arn


def _targets(ctx, tg: str) -> list:
    return sorted((t["Target"]["Id"], t["Target"]["Port"]) for t in ctx.client("elbv2").describe_target_health(
        TargetGroupArn=tg)["TargetHealthDescriptions"])


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
