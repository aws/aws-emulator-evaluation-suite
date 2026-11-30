"""asghc-nlb-target-group-round-trips-its-http-health-check-and-defaults."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-nlb-target-group-round-trips-its-http-health-check-and-defaults"
GROUP = "representation"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (measured: 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

#: The stack's health check, verbatim: HTTP on :4000 at /health-check, 20 s / 10 s, 2 healthy,
#: 10 unhealthy.
_HC = {
    "HealthCheckEnabled": True,
    "HealthCheckProtocol": "HTTP",
    "HealthCheckPort": "4000",
    "HealthCheckPath": "/health-check",
    "HealthCheckIntervalSeconds": 20,
    "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2,
    "UnhealthyThresholdCount": 10,
}


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A TCP target group with an HTTP health check on a different port round-trips every health
    setting, fills the HTTP matcher default, keeps the traffic port distinct from the health
    port, and reports the documented attribute defaults and no load balancer until one is wired.
    """
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    arn = _target_group(ctx, tok, net["vpc"])

    tg = elb.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    got = {k: tg.get(k) for k in ("TargetGroupName", "Protocol", "Port", "VpcId", "TargetType",
                                  *_HC)}
    want = {"TargetGroupName": tok, "Protocol": "TCP", "Port": 44300, "VpcId": net["vpc"],
            "TargetType": "instance", **_HC}
    assert got == want, f"declared values did not round-trip: got {got!r}, want {want!r}"
    assert tg.get("Matcher") == {"HttpCode": "200-399"}, (
        f"an HTTP health check with no matcher gets the documented default: {tg.get('Matcher')!r}")
    assert tg.get("LoadBalancerArns") == [], f"no NLB is wired yet: {tg.get('LoadBalancerArns')!r}"
    assert tg.get("IpAddressType") == "ipv4", f"IpAddressType default: {tg.get('IpAddressType')!r}"

    attrs = {a["Key"]: a["Value"] for a in elb.describe_target_group_attributes(
        TargetGroupArn=arn)["Attributes"]}
    want_attrs = {"deregistration_delay.timeout_seconds": "300",
                  "proxy_protocol_v2.enabled": "false", "stickiness.enabled": "false",
                  "stickiness.type": "source_ip", "preserve_client_ip.enabled": "true",
                  "deregistration_delay.connection_termination.enabled": "false"}
    got_attrs = {k: attrs.get(k) for k in want_attrs}
    assert got_attrs == want_attrs, f"attribute defaults: got {got_attrs!r}, want {want_attrs!r}"

    health = elb.describe_target_health(TargetGroupArn=arn)["TargetHealthDescriptions"]
    assert health == [], f"a fresh group reports targets: {health!r}"


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    Raises on an unexpected code or a deadline miss, so a stuck delete surfaces in
    cleanup_detail instead of passing as clean. A NotFound is success — already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        time.sleep(5)


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type — both halves are load-bearing."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, tok: str, cidr: str = "172.25.0.0/16", subnet_cidr: str = "172.25.0.0/23") -> dict:
    """The stack's VPC and its one isolated /23 subnet (no IGW, no NAT), torn down in reverse."""
    ec2 = ctx.client("ec2")
    az = _usable_az(ctx)
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           f"subnet {subnet}"))
    return {"vpc": vpc, "subnet": subnet, "az": az, "cidr": cidr, "subnet_cidr": subnet_cidr}


def _target_group(ctx, name: str, vpc: str, **overrides) -> str:
    """The stack's NLB target group: TCP 44300, instance targets, HTTP health check on :4000."""
    elb = ctx.client("elbv2")
    kw = dict(_HC)
    kw.update(overrides)
    arn = elb.create_target_group(Name=name, Protocol="TCP", Port=44300, VpcId=vpc,
                                  TargetType="instance",
                                  Tags=[{"Key": "sim2real", "Value": "asghc"}],
                                  **kw)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
