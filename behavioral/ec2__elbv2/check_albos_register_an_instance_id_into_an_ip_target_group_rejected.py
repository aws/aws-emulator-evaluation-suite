"""albos-register-an-instance-id-into-an-ip-target-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-register-an-instance-id-into-an-ip-target-group-rejected"
GROUP = "validation"
SERVICES = ["ec2", "elbv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTargets refuses an instance id on an ip target group with ValidationError and
    registers nothing; DeregisterTargets on that identical never-valid id is refused the same
    way, not treated as the no-op AWS grants a well-formed target that was simply never added.
    """
    vpc, _subnets = _network(ctx)
    elb = ctx.client("elbv2")
    arn = _target_group(ctx, vpc, "/_cluster/health")["TargetGroupArn"]
    bad = {"Id": "i-0123456789abcdef0", "Port": 443}
    expected = f"The IP address '{bad['Id']}' is not a valid IPv4 address"

    code, message = _error(lambda: elb.register_targets(TargetGroupArn=arn, Targets=[bad]))
    assert code == "ValidationError", f"an instance id in an ip group should be ValidationError, got {code!r}"
    assert message == expected, f"the register rejection message: {message!r}"
    assert _health(elb, arn) == {}, f"nothing may register, the group holds {_health(elb, arn)!r}"

    code, message = _error(lambda: elb.deregister_targets(TargetGroupArn=arn, Targets=[bad]))
    assert code == "ValidationError", (
        f"deregistering the same never-valid shape should also be ValidationError, got {code!r}"
    )
    assert message == expected, f"the deregister rejection message: {message!r}"

    elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": _STALE_IPS[1], "Port": 443}])
    assert sorted(_health(elb, arn)) == [_STALE_IPS[1]], (
        f"the address control should register, the group holds {sorted(_health(elb, arn))!r}"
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself if the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be REFUSED but it succeeded: {result!r}")


def _teardown(fn, gone, timeout_s=600.0):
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
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), ("InvalidVpcID.NotFound",)))
    subnets = []
    for cidr, i in _LAYOUT:
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=azs[i],
                                TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _teardown(lambda: ec2.delete_subnet(SubnetId=s),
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
                                     ("TargetGroupNotFound",), 900))
    return tg


def _health(elb, tg_arn):
    """{ip: (state, reason)} for every registered target."""
    return {d["Target"]["Id"]: (d["TargetHealth"]["State"], d["TargetHealth"].get("Reason"))
            for d in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
