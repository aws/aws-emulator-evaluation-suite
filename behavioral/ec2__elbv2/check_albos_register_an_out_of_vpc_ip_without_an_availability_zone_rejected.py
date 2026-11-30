"""albos-register-an-out-of-vpc-ip-without-an-availability-zone-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-register-an-out-of-vpc-ip-without-an-availability-zone-rejected"
GROUP = "validation"
SERVICES = ["ec2", "elbv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTargets refuses a private address outside the VPC CIDR with the exact ValidationError
    message when no AvailabilityZone is given, and registers nothing; the identical call is
    accepted with AvailabilityZone set to a real zone name or to 'all', each reported verbatim."""
    vpc, _subnets, azs = _network(ctx)
    elb = ctx.client("elbv2")
    arn = _target_group(ctx, vpc, "/_cluster/health")["TargetGroupArn"]
    outside = "172.16.0.5"
    expected_message = (
        f"You must specify a valid Availability Zone or select 'all' for all enabled Availability "
        f"zones, since the IP address '{outside}' is outside the VPC"
    )

    no_zone = _code_and_message(lambda: elb.register_targets(
        TargetGroupArn=arn, Targets=[{"Id": outside, "Port": 443}]))
    assert no_zone == ("ValidationError", expected_message), (
        f"registering {outside!r} (outside 10.80.0.0/16) with no AZ: got {no_zone!r}"
    )
    assert _health(elb, arn) == {}, f"the refused target must not register, group holds {_health(elb, arn)!r}"

    elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": outside, "Port": 443, "AvailabilityZone": azs[0]}])
    descs = elb.describe_target_health(TargetGroupArn=arn)["TargetHealthDescriptions"]
    got = [(d["Target"]["Id"], d["Target"].get("AvailabilityZone")) for d in descs]
    assert got == [(outside, azs[0])], (
        f"a real zone name {azs[0]!r} should register the out-of-VPC target under that zone, got {got!r}"
    )

    elb.deregister_targets(TargetGroupArn=arn, Targets=[{"Id": outside, "Port": 443}])
    elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": outside, "Port": 443, "AvailabilityZone": "all"}])
    descs = elb.describe_target_health(TargetGroupArn=arn)["TargetHealthDescriptions"]
    got = [(d["Target"]["Id"], d["Target"].get("AvailabilityZone")) for d in descs]
    assert got == [(outside, "all")], f"with AvailabilityZone='all' it should register, got {got!r}"


#: The target groups' health check, verbatim.
_HEALTH = {
    "HealthCheckEnabled": True, "HealthCheckProtocol": "HTTPS", "HealthCheckPort": "443",
    "HealthCheckIntervalSeconds": 30, "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 3, "Matcher": {"HttpCode": "200,301,302"},
}
#: The subnets that hold the stale addresses: 10.80.4.37 in the second AZ's /22,
#: 10.80.8.112 in the first private /22. The ALB lands in the two private /22s.
_LAYOUT = (("10.80.4.0/22", 1), ("10.80.8.0/22", 0), ("10.80.12.0/22", 1))


def _code_and_message(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself if the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be REFUSED but it succeeded: {result!r}")


def _teardown(fn, gone, timeout_s=600.0):
    """Retry one delete while a dependency (an ENI still releasing) blocks it; raises on any other
    failure, or when the deadline passes, so a leak surfaces rather than being swallowed."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in ("DependencyViolation", "ResourceInUse") or time.monotonic() >= deadline:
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
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), ("InvalidVpcID.NotFound",)))
    subnets = []
    for cidr, i in _LAYOUT:
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=azs[i],
                                TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _teardown(lambda: ec2.delete_subnet(SubnetId=s),
                                               ("InvalidSubnetID.NotFound",)))
        subnets.append(sid)
    return vpc, subnets, azs[:2]


def _target_group(ctx, vpc, path, **extra):
    """An IP-type HTTPS:443 target group with the `_HEALTH` health check on `path`."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    tg = elb.create_target_group(Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip",
                                 HealthCheckPath=path, **_HEALTH, **extra,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                     ("TargetGroupNotFound",), 900))
    return tg


def _health(elb, tg_arn):
    """{ip: (state, reason)} for every registered target."""
    return {d["Target"]["Id"]: (d["TargetHealth"]["State"], d["TargetHealth"].get("Reason"))
            for d in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
