"""albos-health-check-path-with-a-space-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-health-check-path-with-a-space-rejected"
GROUP = "validation"
SERVICES = ["ec2", "elbv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTargetGroup refuses a health-check path that contains a space with ValidationError
    and creates no group; the '/_cluster/health' path, which has none, is accepted.

    """
    vpc, _subnets = _network(ctx)
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    ctx.on_cleanup(lambda: _drop_by_name(elb, name))
    bad_path = "/_cluster health"
    code, message = _error(lambda: elb.create_target_group(
        Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip", HealthCheckPath=bad_path))
    assert code == "ValidationError", f"a path containing a space should be ValidationError, got {code!r}"
    expected = (f"Health check path '{bad_path}' must begin with a '/' character and can only "
                "contain printable ASCII characters, without spaces")
    assert message == expected, f"MSG={message!r}"
    absent_code, absent_message = _error(lambda: elb.describe_target_groups(Names=[name]))
    assert absent_code == "TargetGroupNotFound", f"the refused group must not exist, describe returned {absent_code!r}"
    assert absent_message == "One or more target groups not found", f"MSG={absent_message!r}"
    tg = _target_group(ctx, vpc, "/_cluster/health")
    described = elb.describe_target_groups(TargetGroupArns=[tg["TargetGroupArn"]])["TargetGroups"][0]
    assert described["HealthCheckPath"] == "/_cluster/health", f"the control group reads {described!r}"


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
#: The subnets that hold the stale addresses: 10.80.4.37 in the second AZ's /22,
#: 10.80.8.112 in the first private /22. The ALB lands in the two private /22s.
_LAYOUT = (("10.80.4.0/22", 1), ("10.80.8.0/22", 0), ("10.80.12.0/22", 1))


def _error(fn) -> tuple[str, str]:
    """Run ``fn``, which AWS is expected to refuse, and return the refusal's (code, message)."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("expected the call to be refused, but it succeeded")


def _teardown(fn, what, gone, timeout_s=600.0):
    """Retry ONE teardown while its dependency (an ENI the ALB or a domain is still releasing)
    refuses it; raises once its budget runs out rather than leaving a leak unreported."""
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
                raise AssertionError(f"{what}: delete still failing after {timeout_s}s: {code}") from exc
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
