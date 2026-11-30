"""albos-health-check-matcher-code-above-499-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-health-check-matcher-code-above-499-rejected"
GROUP = "validation"
SERVICES = ["ec2", "elbv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTargetGroup refuses an HTTP matcher holding a code above 499 ('200,600') with
    ValidationError and creates no group; the '200,301,302' matcher is accepted.
    """
    vpc, _subnets = _network(ctx)
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    ctx.on_cleanup(lambda: _drop_by_name(elb, name))
    bad_code = "200,600"
    err = _error(lambda: elb.create_target_group(Name=name, Protocol="HTTPS", Port=443, VpcId=vpc,
                                                 TargetType="ip", Matcher={"HttpCode": bad_code}))
    want = ("ValidationError", "Health check matcher HTTP code '600' must be within '200-499' inclusive")
    got = (err["Code"], err["Message"])
    assert got == want, f"matcher {bad_code!r} should be {want!r}, got {got!r}"
    absent = _error(lambda: elb.describe_target_groups(Names=[name]))
    want_absent = ("TargetGroupNotFound", "One or more target groups not found")
    got_absent = (absent["Code"], absent["Message"])
    assert got_absent == want_absent, f"the refused group must not exist, describe returned {got_absent!r}, expected {want_absent!r}"
    tg = _target_group(ctx, vpc, "/_cluster/health")
    assert tg["Matcher"] == {"HttpCode": "200,301,302"}, f"the control group's matcher reads {tg['Matcher']!r}"


def _drop_by_name(elb, name):
    """Teardown for a group a faithful target REFUSED to create; deletes it if one did."""
    try:
        found = elb.describe_target_groups(Names=[name])["TargetGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TargetGroupNotFound":
            return
        raise
    for tg in found:
        _teardown(lambda a=tg["TargetGroupArn"]: elb.delete_target_group(TargetGroupArn=a),
                  f"target group {name}", ("TargetGroupNotFound",), 120)


#: The target groups' health check.
_HEALTH = {
    "HealthCheckEnabled": True, "HealthCheckProtocol": "HTTPS", "HealthCheckPort": "443",
    "HealthCheckIntervalSeconds": 30, "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 3, "Matcher": {"HttpCode": "200,301,302"},
}
#: The three /22 subnets, each pinned to one of two AZs.
_LAYOUT = (("10.80.4.0/22", 1), ("10.80.8.0/22", 0), ("10.80.12.0/22", 1))


def _error(fn) -> dict:
    """The {"Code", "Message"} fn() raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _teardown(fn, what, gone, timeout_s=600.0):
    """Retry ONE teardown while its dependency (an ENI the ALB or a domain is still releasing)
    refuses it; raises once the deadline passes so a failed delete never passes as clean."""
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
