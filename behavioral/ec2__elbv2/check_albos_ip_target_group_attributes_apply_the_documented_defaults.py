"""albos-ip-target-group-attributes-apply-the-documented-defaults."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-ip-target-group-attributes-apply-the-documented-defaults"
GROUP = "representation"
SERVICES = ["ec2", "elbv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A target group created with no attributes reports the documented defaults: a 300 s
    deregistration delay, stickiness off on an lb_cookie, no slow start, round robin, and
    cross-zone deferring to the load balancer.
    """
    vpc = _network(ctx)
    elb = ctx.client("elbv2")
    tg = _target_group(ctx, vpc, "/")
    attrs = {a["Key"]: a["Value"] for a in elb.describe_target_group_attributes(
        TargetGroupArn=tg["TargetGroupArn"])["Attributes"]}
    want = {"deregistration_delay.timeout_seconds": "300", "stickiness.enabled": "false",
            "stickiness.type": "lb_cookie", "stickiness.lb_cookie.duration_seconds": "86400",
            "slow_start.duration_seconds": "0", "load_balancing.algorithm.type": "round_robin",
            "load_balancing.cross_zone.enabled": "use_load_balancer_configuration"}
    got = {k: attrs.get(k) for k in want}
    assert got == want, f"the default attributes read {got!r}, documented {want!r} (all: {attrs!r})"


#: The target group's health check.
_HEALTH = {
    "HealthCheckEnabled": True, "HealthCheckProtocol": "HTTPS", "HealthCheckPort": "443",
    "HealthCheckIntervalSeconds": 30, "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 3, "Matcher": {"HttpCode": "200,301,302"},
}


def _teardown(fn, what, gone, timeout_s=300.0):
    """Retry ONE delete while a dependency still releasing refuses it; raises past the deadline or
    on any other failure, never swallowing a leak silently."""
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
                raise AssertionError(f"{what} did not delete within {timeout_s}s: {code}: {exc}") from exc
        time.sleep(10)


def _tag_spec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx):
    """Own VPC; never the default VPC. A target group needs only its VpcId, so no subnets."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-albos-")
    vpc = ec2.create_vpc(CidrBlock="10.80.0.0/16", TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     ("InvalidVpcID.NotFound",)))
    return vpc


def _target_group(ctx, vpc, path, **extra):
    """An IP-type HTTPS:443 target group with the `_HEALTH` health check on `path`."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-albos-")
    tg = elb.create_target_group(Name=name, Protocol="HTTPS", Port=443, VpcId=vpc, TargetType="ip",
                                 HealthCheckPath=path, **_HEALTH, **extra,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", ("TargetGroupNotFound",), 300))
    return tg


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
