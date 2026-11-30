"""ip-target-registration-batch-is-rejected-or-accepted-atomically."""

from __future__ import annotations

import random
import time

from behavioral_harness import tags

CHECK = "ip-target-registration-batch-is-rejected-or-accepted-atomically"
GROUP = "ip-target-registration"
SERVICES = ["ec2", "elbv2"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """RegisterTargets batching a valid in-subnet IP with a private IP outside the VPC CIDR and no
    AvailabilityZone is refused with ValidationError, and registers neither target; the identical
    batch with AvailabilityZone=all on the outside IP registers both.
    """
    tok = ctx.unique_name("sim2real-nb-")
    elb = ctx.client("elbv2")
    net = _vpc(ctx, tok)
    tg = _ip_group(ctx, tok, net["vpc"])
    inside = f"10.{net['octet']}.128.20"
    outside = "172.16.5.5"
    code, message = _error(lambda: elb.register_targets(
        TargetGroupArn=tg, Targets=[{"Id": inside, "Port": 443}, {"Id": outside, "Port": 443}]))
    assert code == "ValidationError", f"expected ValidationError, got {code!r}: {message!r}"
    assert message == (
        "You must specify a valid Availability Zone or select 'all' for all enabled Availability "
        f"zones, since the IP address '{outside}' is outside the VPC"
    ), f"mixed-batch refusal message: {message!r}"
    assert _targets(ctx, tg) == [], (
        f"a batch with one out-of-VPC target must leave neither target registered, got {_targets(ctx, tg)!r}"
    )
    elb.register_targets(TargetGroupArn=tg, Targets=[
        {"Id": inside, "Port": 443}, {"Id": outside, "Port": 443, "AvailabilityZone": "all"}])
    health = elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
    placed = sorted((h["Target"]["Id"], h["Target"].get("AvailabilityZone")) for h in health)
    assert placed == [(inside, net["azs"][0]), (outside, "all")], (
        f"both targets should register, the in-subnet one in {net['azs'][0]!r}, got {placed!r}"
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
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _retry_delete(fn, budget_s: float = 240) -> None:
    """A delete that may meet DependencyViolation while an ALB's ENIs are still being released;
    any other failure, or one still live past the budget, raises."""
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


def _vpc(ctx, tok: str) -> dict:
    """A fresh VPC with two subnets in two AZs and one security group -- a
    private tier, with no NAT."""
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
    return {"vpc": vpc, "cidr": cidr, "octet": octet, "subnets": subnets, "sg": sg, "azs": azs[:2]}


def _ip_group(ctx, name: str, vpc: str) -> str:
    """The target group: HTTPS:443, IP targets, HTTPS health check on /."""
    elb = ctx.client("elbv2")
    tg = elb.create_target_group(
        Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip", HealthCheckEnabled=True,
        HealthCheckProtocol="HTTPS", HealthCheckPort="443", HealthCheckPath="/",
        HealthyThresholdCount=2, UnhealthyThresholdCount=5, Matcher={"HttpCode": "200,302"},
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: elb.delete_target_group(TargetGroupArn=arn)))
    return arn


def _targets(ctx, tg: str) -> list:
    return sorted((t["Target"]["Id"], t["Target"]["Port"]) for t in ctx.client("elbv2").describe_target_health(
        TargetGroupArn=tg)["TargetHealthDescriptions"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
