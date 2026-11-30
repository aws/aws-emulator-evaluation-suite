"""ip-target-in-the-vpc-cidr-but-outside-every-subnet-rejected."""

from __future__ import annotations

import random
import time

from behavioral_harness import tags

CHECK = "ip-target-in-the-vpc-cidr-but-outside-every-subnet-rejected"
GROUP = "ip-target-registration"
SERVICES = ["ec2", "elbv2"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """An IP target inside the VPC CIDR but in no subnet is refused with ValidationError and
    registers nothing, while an address inside a subnet is accepted in that subnet's AZ: ELBv2
    resolves the address against the VPC's subnets, not just its CIDR."""
    tok = ctx.unique_name("sim2real-nb-")
    elb = ctx.client("elbv2")
    net = _vpc(ctx, tok)
    tg = _ip_group(ctx, tok, net["vpc"])
    stray = f"10.{net['octet']}.10.20"   # inside 10.x.0.0/16, outside both /20 subnets
    code, message = _error(lambda: elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": stray, "Port": 443}]))
    assert code == "ValidationError", f"expected ValidationError, got {code!r}: {message!r}"
    assert message == (
        f"The IP address '{stray}' is within the VPC, but is not within a VPC subnet so it can't be "
        "registered"), f"out-of-subnet refusal message: {message!r}"
    assert _targets(ctx, tg) == [], f"the refused registration must leave no target, got {_targets(ctx, tg)!r}"
    inside = f"10.{net['octet']}.128.20"  # inside the first subnet
    elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": inside, "Port": 443}])
    health = elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
    placed = [(h["Target"]["Id"], h["Target"]["Port"], h["Target"].get("AvailabilityZone")) for h in health]
    assert placed == [(inside, 443, net["azs"][0])], (
        f"the in-subnet target should be registered in {net['azs'][0]!r}, got {placed!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be REFUSED but it succeeded: {result!r}")


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": "api-and-observability"}]}]


def _retry_delete(label: str, fn, budget_s: float = 240) -> None:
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
    """A fresh VPC with two private subnets in two AZs and one security group, with no NAT.
    With igw=True an internet gateway is attached (still no route)."""
    ec2 = ctx.client("ec2")
    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"an ALB needs two AZs, the region offers {azs!r}"
    octet = random.randint(64, 250)
    cidr = f"10.{octet}.0.0/16"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(f"vpc {vpc}", lambda: ec2.delete_vpc(VpcId=vpc)))
    subnets = []
    for i, az in enumerate(azs[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.{octet}.{128 + 16 * i}.0/20", AvailabilityZone=az,
                                TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_delete(f"subnet {s}", lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg = ec2.create_security_group(GroupName=f"{tok}-alb-sg", Description="sim2real ALB", VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(f"sg {sg}", lambda: ec2.delete_security_group(GroupId=sg)))
    out = {"vpc": vpc, "cidr": cidr, "octet": octet, "subnets": subnets, "sg": sg, "azs": azs[:2]}
    if igw:
        gw = ec2.create_internet_gateway(TagSpecifications=_tagspec("internet-gateway", tok))
        gw_id = gw["InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: _retry_delete(f"igw {gw_id}",
                                             lambda: ec2.delete_internet_gateway(InternetGatewayId=gw_id)))
        ec2.attach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc)
        ctx.on_cleanup(lambda: _retry_delete(f"igw attachment {gw_id}", lambda: ec2.detach_internet_gateway(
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
    ctx.on_cleanup(lambda: _retry_delete(f"alb {name}", lambda: elb.delete_load_balancer(LoadBalancerArn=arn)))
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
    raise RuntimeError(f"ENIs of ALB {name} in {vpc} not released within {budget_s}s")


def _ip_group(ctx, name: str, vpc: str) -> str:
    """A target group: HTTPS:443, IP targets, HTTPS health check on /."""
    elb = ctx.client("elbv2")
    tg = elb.create_target_group(
        Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip", HealthCheckEnabled=True,
        HealthCheckProtocol="HTTPS", HealthCheckPort="443", HealthCheckPath="/",
        HealthyThresholdCount=2, UnhealthyThresholdCount=5, Matcher={"HttpCode": "200,302"},
        Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_delete(f"target group {name}",
                                         lambda: elb.delete_target_group(TargetGroupArn=arn)))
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
