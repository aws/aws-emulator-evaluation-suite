"""target-health-reason-and-description-present-unless-healthy."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-health-reason-and-description-present-unless-healthy"
GROUP = "target-health"
SERVICES = ["elbv2"]

_TAG = [{"Key": "sim2real", "Value": "target-health-reason-description"}]
_VPC_CIDR = "10.61.0.0/16"
_LB_SUBNETS = ("10.61.1.0/24", "10.61.2.0/24")
_SILENT_SUBNET = "10.61.3.0/24"
_SILENT_IP = "10.61.3.10"
_ABSENT_IP = "10.61.3.11"
_NOT_IN_USE_TEXT = "Target group is not configured to receive traffic from the load balancer"
_NOT_REGISTERED_TEXT = "Target is not registered to the target group"
_TIMEOUT_TEXT = "Request timed out"
_FAILED_TEXT = "Health checks failed"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it matches ``pattern`` in full; any other form raises."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern!r}"
    )
    return value


def _elb_arn(ctx, resource: str, name: str) -> str:
    """The documented ARN form of a load balancer or target group this check named."""
    return (rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":{resource}/{re.escape(name)}/[0-9a-f]{{16}}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap_s: float) -> float:
    """A poll deadline under the runner's remaining budget, never in the past."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(10.0, min(cap_s, left - 120.0))


def _health(elb, tg_arn, ip=None):
    """The TargetHealth rows of a target group, or of one named target."""
    kwargs = {"TargetGroupArn": tg_arn}
    if ip is not None:
        kwargs["Targets"] = [{"Id": ip, "Port": 8080}]
    return elb.describe_target_health(**kwargs)["TargetHealthDescriptions"]


def _wait_state(ctx, elb, tg_arn, want, cap_s):
    """Poll until the group's one target reports ``want``; raise with the last row on timeout."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    last = None
    while True:
        rows = _health(elb, tg_arn)
        if len(rows) == 1:
            last = rows[0]["TargetHealth"]
            if last.get("State") == want:
                return last
        if time.monotonic() > deadline:
            raise AssertionError(f"target never reached {want!r}; last rows {rows!r}")
        time.sleep(2)


def _wait_lb_active(ctx, elb, arn):
    """Poll until a load balancer is active; a failed provision raises."""
    deadline = time.monotonic() + _left(ctx, 600.0)
    while True:
        state = elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]
        if state["Code"] == "active":
            return
        if state["Code"] == "failed" or time.monotonic() > deadline:
            raise AssertionError(f"load balancer did not become active: {state!r}")
        time.sleep(2)


def _delete_lb(elb, arn):
    elb.delete_load_balancer(LoadBalancerArn=arn)
    elb.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_after_enis(ec2, filter_name, value, delete):
    """Delete a network resource once no interface holds it; ELB interfaces release late."""
    deadline = time.monotonic() + 600.0
    while ec2.describe_network_interfaces(
        Filters=[{"Name": filter_name, "Values": [value]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"network interfaces still hold {value} after 600 s")
        time.sleep(2)
    delete()


def _network(ctx, ec2):
    """A VPC with two load-balancer subnets in two zones, a target subnet and a security group."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"need two available zones, region offers {zones!r}"
    spec = [{"ResourceType": "vpc", "Tags": _TAG}]
    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=spec)["Vpc"]["VpcId"]
    _shaped(vpc, r"vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?", "VpcId")
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnets = []
    for cidr, zone in zip((*_LB_SUBNETS, _SILENT_SUBNET), (zones[0], zones[1], zones[0])):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
        )["Subnet"]["SubnetId"]
        _shaped(sid, r"subnet-[0-9a-f]{8}(?:[0-9a-f]{9})?", "SubnetId")
        ctx.on_cleanup(_teardown(
            lambda s=sid: _delete_after_enis(
                ec2, "subnet-id", s, lambda: ec2.delete_subnet(SubnetId=s)),
            "InvalidSubnetID.NotFound",
        ))
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-th-"), Description="sim2real target health",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    _shaped(sg, r"sg-[0-9a-f]{8}(?:[0-9a-f]{9})?", "GroupId")
    ctx.on_cleanup(_teardown(
        lambda g=sg: _delete_after_enis(
            ec2, "group-id", g, lambda: ec2.delete_security_group(GroupId=g)),
        "InvalidGroup.NotFound",
    ))
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
                        "IpRanges": [{"CidrIp": _VPC_CIDR}]} for p in (80, 8080)],
    )
    return vpc, subnets, sg


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An unused target (not in use, or not registered) and an unhealthy one (timed out, failed
    checks) each carry a Reason and its documented Description; the same target turned healthy by
    a matcher fix carries neither.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    base = ctx.unique_name("sim2real-th-")
    vpc, subnets, sg = _network(ctx, ec2)

    ip_name, alb_name, alb_lb_name, nlb_name = (f"{base}-{s}" for s in ("ip", "alb", "a", "n"))
    ip_tg = elb.create_target_group(
        Name=ip_name, Protocol="HTTP", Port=8080, VpcId=vpc, TargetType="ip",
        HealthCheckIntervalSeconds=5, HealthCheckTimeoutSeconds=2,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2, Tags=_TAG,
    )["TargetGroups"][0]["TargetGroupArn"]
    _shaped(ip_tg, _elb_arn(ctx, "targetgroup", ip_name), "ip TargetGroupArn")
    ctx.on_cleanup(_teardown(lambda a=ip_tg: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
    alb_tg = elb.create_target_group(
        Name=alb_name, Protocol="TCP", Port=80, VpcId=vpc, TargetType="alb",
        HealthCheckProtocol="HTTP", HealthCheckPath="/", HealthCheckIntervalSeconds=10,
        HealthCheckTimeoutSeconds=6, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Matcher={"HttpCode": "202"}, Tags=_TAG,
    )["TargetGroups"][0]["TargetGroupArn"]
    _shaped(alb_tg, _elb_arn(ctx, "targetgroup", alb_name), "alb TargetGroupArn")
    ctx.on_cleanup(_teardown(lambda a=alb_tg: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))

    # A registered target in a group no listener uses is unused, with its reason and text.
    elb.register_targets(TargetGroupArn=ip_tg, Targets=[{"Id": _SILENT_IP, "Port": 8080}])
    unused = _wait_state(ctx, elb, ip_tg, "unused", 120.0)
    got = (unused.get("Reason"), unused.get("Description"))
    assert got == ("Target.NotInUse", _NOT_IN_USE_TEXT), f"unused target reported {unused!r}"

    # Naming a target the group never registered reports it unused, not registered.
    absent = _health(elb, ip_tg, _ABSENT_IP)
    assert len(absent) == 1, f"expected one row for the named target, got {absent!r}"
    got = (absent[0]["Target"]["Id"], absent[0]["TargetHealth"].get("State"),
           absent[0]["TargetHealth"].get("Reason"), absent[0]["TargetHealth"].get("Description"))
    want = (_ABSENT_IP, "unused", "Target.NotRegistered", _NOT_REGISTERED_TEXT)
    assert got == want, f"an unregistered target read {got!r}, expected {want!r}"

    alb = elb.create_load_balancer(
        Name=alb_lb_name, Type="application", Scheme="internal", Subnets=subnets[:2],
        SecurityGroups=[sg], Tags=_TAG,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    _shaped(alb, _elb_arn(ctx, "loadbalancer/app", alb_lb_name), "application LoadBalancerArn")
    ctx.on_cleanup(_teardown(lambda a=alb: _delete_lb(elb, a), "LoadBalancerNotFound"))
    _wait_lb_active(ctx, elb, alb)
    elb.create_listener(
        LoadBalancerArn=alb, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": "ok"}}],
    )
    elb.create_listener(
        LoadBalancerArn=alb, Protocol="HTTP", Port=8080,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": ip_tg}],
    )

    # An address with nothing behind it fails its checks by timing out.
    silent = _wait_state(ctx, elb, ip_tg, "unhealthy", 300.0)
    got = (silent.get("Reason"), silent.get("Description"))
    assert got == ("Target.Timeout", _TIMEOUT_TEXT), f"silent target reported {silent!r}"

    elb.register_targets(TargetGroupArn=alb_tg, Targets=[{"Id": alb, "Port": 80}])
    # Deleting the group releases the registration, which must go before the target's delete.
    ctx.on_cleanup(_teardown(lambda a=alb_tg: elb.delete_target_group(TargetGroupArn=a),
                             "TargetGroupNotFound"))
    nlb = elb.create_load_balancer(
        Name=nlb_name, Type="network", Scheme="internal", Subnets=subnets[:2], Tags=_TAG,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    _shaped(nlb, _elb_arn(ctx, "loadbalancer/net", nlb_name), "network LoadBalancerArn")
    ctx.on_cleanup(_teardown(lambda a=nlb: _delete_lb(elb, a), "LoadBalancerNotFound"))
    _wait_lb_active(ctx, elb, nlb)
    elb.create_listener(
        LoadBalancerArn=nlb, Protocol="TCP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": alb_tg}],
    )

    # The front answers 200 where the matcher wants 202, so its checks fail.
    mismatch = _wait_state(ctx, elb, alb_tg, "unhealthy", 600.0)
    got = (mismatch.get("Reason"), mismatch.get("Description"))
    want = ("Target.FailedHealthChecks", _FAILED_TEXT)
    assert got == want, f"mismatched target reported {mismatch!r}, expected {want!r}"

    elb.modify_target_group(TargetGroupArn=alb_tg, Matcher={"HttpCode": "200"})
    healthy = _wait_state(ctx, elb, alb_tg, "healthy", 600.0)
    assert "Reason" not in healthy and "Description" not in healthy, (
        f"a healthy target still carries a reason or description: {healthy!r}"
    )

    # The silent target is unaffected by the other group's recovery.
    still = _health(elb, ip_tg, _SILENT_IP)[0]["TargetHealth"]
    got = (still.get("State"), still.get("Reason"), still.get("Description"))
    assert got == ("unhealthy", "Target.Timeout", _TIMEOUT_TEXT), (
        f"the silent target changed to {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
