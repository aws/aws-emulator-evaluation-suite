"""gateway-target-leaves-and-reenters-service-with-backend-answer."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-leaves-and-reenters-service-with-backend-answer"
GROUP = "target-health"
SERVICES = ["elbv2"]

_CIDR = "10.73.0.0/16"
_SETTLE_BUDGET_S = 420.0
_GONE_WAIT_S = 400.0
_HEX16 = "[0-9a-f]{16}"
_EC2_ID = "[0-9a-f]{8,17}"
# Each target-side reason a failing appliance may carry, with the description AWS gives it.
_OUT_OF_SERVICE = {
    "Target.ResponseCodeMismatch": "Health checks failed with these codes: 503",
    "Target.Timeout": "Connection to target timed out",
    "Target.FailedHealthChecks": "Health checks failed",
}


def _elb_arn(ctx, resource):
    """The documented Elastic Load Balancing ARN form for ``resource`` in this Region and account."""
    return rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:{resource}"


def _shaped(value, pattern, what):
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} has the form {value!r}"
    return value


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, cap_s=_SETTLE_BUDGET_S):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_lb(elb, arn):
    """Delete a load balancer and wait until it no longer describes."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"load balancer still describes {_GONE_WAIT_S:.0f}s after delete")
        time.sleep(2)


def _after_enis_leave(ec2, field, value, delete, not_found):
    """Run ``delete`` once no network interface is left on the group or subnet it removes."""
    deadline = time.monotonic() + _GONE_WAIT_S
    while ec2.describe_network_interfaces(
        Filters=[{"Name": field, "Values": [value]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"interfaces still on {field} after {_GONE_WAIT_S:.0f}s")
        time.sleep(2)
    _teardown(delete, not_found)()


def _health(elb, tg_arn):
    descs = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {d["Target"]["Id"]: d["TargetHealth"] for d in descs}


def _fixed(code):
    return [{
        "Type": "fixed-response",
        "FixedResponseConfig": {"StatusCode": code, "ContentType": "text/plain", "MessageBody": "hc"},
    }]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Gateway Load Balancer takes an IP target out of service as unhealthy, with a target-side
    reason, once its HTTP health check answers 503 instead of 200-399, and puts it back in service
    as healthy, with no reason, once it answers 200 again.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    def ec2_tags(kind):
        return [{"ResourceType": kind, "Tags": marker}]

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    _shaped(vpc, f"vpc-{_EC2_ID}", "VPC id")
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the application load balancer backend needs two zones; found {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.73.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=ec2_tags("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sn: _after_enis_leave(
            ec2, "subnet-id", s, lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        _shaped(sn, f"subnet-{_EC2_ID}", "subnet id")
        subnets.append(sn)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-gwhc-"), Description="sim2real appliance health port",
        VpcId=vpc, TagSpecifications=ec2_tags("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _after_enis_leave(
        ec2, "group-id", sg, lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    _shaped(sg, f"sg-{_EC2_ID}", "security group id")
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": _CIDR}],
    }])

    groups = []
    ctx.on_cleanup(lambda: [
        _teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound")()
        for arn in groups
    ])

    def balancer(prefix, kind, **kw):
        name = ctx.unique_name(prefix)[:32]
        lb = elb.create_load_balancer(Name=name, Tags=marker, **kw)["LoadBalancers"][0]
        ctx.on_cleanup(lambda a=lb["LoadBalancerArn"]: _drop_lb(elb, a))
        return _shaped(
            lb["LoadBalancerArn"], _elb_arn(ctx, f"loadbalancer/{kind}/{re.escape(name)}/{_HEX16}"),
            "load balancer ARN")

    # The appliance health endpoint is an internal load balancer node answering a fixed response.
    backend = balancer(
        "sim2real-gwb-", "app", Subnets=subnets, SecurityGroups=[sg], Scheme="internal", Type="application")
    gateway = balancer("sim2real-gwl-", "gwy", Subnets=subnets[:1], Type="gateway")
    for arn in (backend, gateway):
        state = _until(
            ctx,
            lambda a=arn: elb.describe_load_balancers(LoadBalancerArns=[a])["LoadBalancers"][0]["State"],
            lambda s: s["Code"] == "active", "load balancer active",
        )
        assert state["Code"] == "active", f"load balancer reached {state!r}, expected active"

    backend_listener = elb.create_listener(
        LoadBalancerArn=backend, Protocol="HTTP", Port=80, DefaultActions=_fixed("200"),
    )["Listeners"][0]["ListenerArn"]
    _shaped(
        backend_listener,
        _elb_arn(ctx, f"listener/{re.escape(backend.split(':loadbalancer/', 1)[1])}/{_HEX16}"),
        "listener ARN")
    eni_desc = "ELB " + backend.split(":loadbalancer/", 1)[1]
    enis = _until(
        ctx,
        lambda: ec2.describe_network_interfaces(Filters=[
            {"Name": "description", "Values": [eni_desc]},
            {"Name": "subnet-id", "Values": [subnets[0]]},
        ])["NetworkInterfaces"],
        lambda e: len(e) == 1 and bool(e[0].get("PrivateIpAddress")),
        "the backend interface in the gateway's subnet",
    )
    appliance = enis[0]["PrivateIpAddress"]
    assert ipaddress.ip_address(appliance) in ipaddress.ip_network(_CIDR), (
        f"appliance address {appliance!r} lies outside {_CIDR}"
    )

    tg_name = ctx.unique_name("sim2real-gwt-")[:32]
    tg = elb.create_target_group(
        Name=tg_name, Protocol="GENEVE", Port=6081, VpcId=vpc,
        TargetType="ip", HealthCheckProtocol="HTTP", HealthCheckPort="80", HealthCheckPath="/",
        HealthCheckIntervalSeconds=5, HealthCheckTimeoutSeconds=2,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2, Tags=marker,
    )["TargetGroups"][0]
    groups.append(tg["TargetGroupArn"])
    # A GENEVE group's id runs to 18 hex digits.
    _shaped(
        tg["TargetGroupArn"], _elb_arn(ctx, f"targetgroup/{re.escape(tg_name)}/[0-9a-f]{{16,18}}"),
        "target group ARN")
    assert tg.get("Matcher") == {"HttpCode": "200-399"}, f"GENEVE group matcher is {tg.get('Matcher')!r}"
    elb.register_targets(TargetGroupArn=tg["TargetGroupArn"], Targets=[{"Id": appliance}])
    elb.create_listener(
        LoadBalancerArn=gateway, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}],
    )

    def appliance_health():
        return _health(elb, tg["TargetGroupArn"]).get(appliance)

    def in_state(want):
        return lambda th: th is not None and th["State"] == want

    def verdict(th):
        return th["State"], th.get("Reason"), th.get("Description")

    first = _until(ctx, appliance_health, in_state("healthy"), "appliance in service")
    assert verdict(first) == ("healthy", None, None), f"an in-service appliance reported {first!r}"

    elb.modify_listener(ListenerArn=backend_listener, DefaultActions=_fixed("503"))
    out = _until(ctx, appliance_health, in_state("unhealthy"), "appliance out of service")
    # The failing probe's reason depends on which health checker reached consensus first.
    reason = out.get("Reason")
    assert reason in _OUT_OF_SERVICE, f"an appliance answering 503 reported {out!r}"
    assert out.get("Description") == _OUT_OF_SERVICE[reason], (
        f"an appliance out of service with {reason} described as {out.get('Description')!r}"
    )

    elb.modify_listener(ListenerArn=backend_listener, DefaultActions=_fixed("200"))
    back = _until(ctx, appliance_health, in_state("healthy"), "appliance back in service")
    assert verdict(back) == ("healthy", None, None), f"an appliance answering 200 again reported {back!r}"
    listed = elb.describe_target_health(
        TargetGroupArn=tg["TargetGroupArn"], Targets=[{"Id": appliance, "Port": 6081}],
    )["TargetHealthDescriptions"]
    assert [d["Target"]["Id"] for d in listed] == [appliance], f"a targeted read listed {listed!r}"
    assert listed[0]["HealthCheckPort"] == "80", f"health check port read as {listed[0]['HealthCheckPort']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
