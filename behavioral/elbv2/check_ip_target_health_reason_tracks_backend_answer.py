"""ip-target-health-reason-tracks-backend-answer."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ip-target-health-reason-tracks-backend-answer"
GROUP = "target-health"
SERVICES = ["elbv2"]

_CIDR = "10.72.0.0/16"
_SETTLE_BUDGET_S = 420.0
_GONE_WAIT_S = 400.0
# Three times the 5 s interval x 2 unhealthy threshold of the groups below.
_HOLD_S = 30.0
_HEX16 = "[0-9a-f]{16}"
_EC2_ID = "[0-9a-f]{8,17}"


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
    """An IP target's unhealthy reason names its failure: ResponseCodeMismatch with the code for
    an unmatched answer, FailedHealthChecks for a refused port, Timeout for a filtered one; healthy
    targets carry no reason, and fixing only the cause makes each healthy again.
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
    assert len(zones) >= 2, f"an application load balancer needs two zones; found {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.72.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=ec2_tags("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sn: _after_enis_leave(
            ec2, "subnet-id", s, lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        _shaped(sn, f"subnet-{_EC2_ID}", "subnet id")
        subnets.append(sn)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-hc-"), Description="sim2real health check path",
        VpcId=vpc, TagSpecifications=ec2_tags("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _after_enis_leave(
        ec2, "group-id", sg, lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    _shaped(sg, f"sg-{_EC2_ID}", "security group id")
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 81, "IpRanges": [{"CidrIp": _CIDR}],
    }])

    groups = []
    ctx.on_cleanup(lambda: [
        _teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound")()
        for arn in groups
    ])

    def balancer(prefix):
        name = ctx.unique_name(prefix)[:32]
        lb = elb.create_load_balancer(
            Name=name, Subnets=subnets, SecurityGroups=[sg],
            Scheme="internal", Type="application", Tags=marker,
        )["LoadBalancers"][0]
        ctx.on_cleanup(lambda a=lb["LoadBalancerArn"]: _drop_lb(elb, a))
        return _shaped(
            lb["LoadBalancerArn"], _elb_arn(ctx, f"loadbalancer/app/{re.escape(name)}/{_HEX16}"),
            "load balancer ARN")

    def listener_arn(lb_arn, arn):
        lb_path = re.escape(lb_arn.split(":loadbalancer/", 1)[1])
        return _shaped(arn, _elb_arn(ctx, f"listener/{lb_path}/{_HEX16}"), "listener ARN")

    backend = balancer("sim2real-hcb-")
    front = balancer("sim2real-hcf-")
    for arn in (backend, front):
        state = _until(
            ctx,
            lambda a=arn: elb.describe_load_balancers(LoadBalancerArns=[a])["LoadBalancers"][0]["State"],
            lambda s: s["Code"] == "active", "load balancer active",
        )
        assert state["Code"] == "active", f"load balancer reached {state!r}, expected active"

    backend_listener = listener_arn(backend, elb.create_listener(
        LoadBalancerArn=backend, Protocol="HTTP", Port=80, DefaultActions=_fixed("200"),
    )["Listeners"][0]["ListenerArn"])
    eni_desc = "ELB " + backend.split(":loadbalancer/", 1)[1]
    enis = _until(
        ctx,
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "description", "Values": [eni_desc]}])["NetworkInterfaces"],
        lambda e: len(e) == len(subnets) and all(i.get("PrivateIpAddress") for i in e),
        "one backend interface per subnet",
    )
    backend_ips = sorted(i["PrivateIpAddress"] for i in enis)
    assert all(ipaddress.ip_address(ip) in ipaddress.ip_network(_CIDR) for ip in backend_ips), (
        f"backend interface addresses {backend_ips!r} lie outside {_CIDR}"
    )

    def target_group(port, matcher):
        name = ctx.unique_name(f"sim2real-hc{port}-")[:32]
        arn = elb.create_target_group(
            Name=name, Protocol="HTTP", Port=port,
            VpcId=vpc, TargetType="ip", HealthCheckProtocol="HTTP", HealthCheckPath="/",
            HealthCheckIntervalSeconds=5, HealthCheckTimeoutSeconds=2,
            HealthyThresholdCount=2, UnhealthyThresholdCount=2, Matcher={"HttpCode": matcher},
            Tags=marker,
        )["TargetGroups"][0]["TargetGroupArn"]
        groups.append(arn)
        _shaped(arn, _elb_arn(ctx, f"targetgroup/{re.escape(name)}/{_HEX16}"), "target group ARN")
        elb.register_targets(
            TargetGroupArn=arn, Targets=[{"Id": ip, "Port": port} for ip in backend_ips])
        return arn

    # 80 answers, 81 is open with nothing listening, 82 is closed by the security group.
    answered, refused, blocked = target_group(80, "200"), target_group(81, "200"), target_group(82, "200")
    front_listener = listener_arn(front, elb.create_listener(
        LoadBalancerArn=front, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": answered}],
    )["Listeners"][0]["ListenerArn"])
    for priority, arn in ((10, refused), (20, blocked)):
        elb.create_rule(
            ListenerArn=front_listener, Priority=priority,
            Conditions=[{"Field": "path-pattern", "Values": [f"/route{priority}"]}],
            Actions=[{"Type": "forward", "TargetGroupArn": arn}],
        )

    def settled(want):
        def done(h):
            return set(h) == set(backend_ips) and all(v["State"] == want for v in h.values())
        return done

    def verdicts(health):
        return {(v.get("Reason"), v.get("Description")) for v in health.values()}

    healthy = _until(ctx, lambda: _health(elb, answered), settled("healthy"), "answered targets healthy")
    assert verdicts(healthy) == {(None, None)}, (
        f"a healthy target carries a reason or description: {healthy!r}"
    )
    refused_health = _until(ctx, lambda: _health(elb, refused), settled("unhealthy"), "refused targets unhealthy")
    assert verdicts(refused_health) == {("Target.FailedHealthChecks", "Health checks failed")}, (
        f"targets refusing the health check connection reported {refused_health!r}"
    )
    blocked_health = _until(ctx, lambda: _health(elb, blocked), settled("unhealthy"), "blocked targets unhealthy")
    assert verdicts(blocked_health) == {("Target.Timeout", "Request timed out")}, (
        f"targets whose health check port is closed by the security group reported {blocked_health!r}"
    )

    elb.modify_listener(ListenerArn=backend_listener, DefaultActions=_fixed("404"))
    failing = _until(ctx, lambda: _health(elb, answered), settled("unhealthy"), "answered targets unhealthy")
    assert verdicts(failing) == {
        ("Target.ResponseCodeMismatch", "Health checks failed with these codes: [404]")
    }, f"targets answering 404 against matcher 200 reported {failing!r}"

    modified = elb.modify_target_group(TargetGroupArn=answered, Matcher={"HttpCode": "200,404"})
    assert modified["TargetGroups"][0]["Matcher"] == {"HttpCode": "200,404"}, modified["TargetGroups"]
    widened = _until(ctx, lambda: _health(elb, answered), settled("healthy"), "healthy under matcher 200,404")
    assert verdicts(widened) == {(None, None)}, f"a target healthy again still carries a reason: {widened!r}"

    # Repairing each cause, and nothing else, brings its targets back.
    elb.create_listener(LoadBalancerArn=backend, Protocol="HTTP", Port=81, DefaultActions=_fixed("200"))
    repaired = _until(ctx, lambda: _health(elb, refused), settled("healthy"), "refused targets healthy once 81 listens")
    assert verdicts(repaired) == {(None, None)}, f"repaired refused targets reported {repaired!r}"
    elb.create_listener(LoadBalancerArn=backend, Protocol="HTTP", Port=82, DefaultActions=_fixed("200"))
    # Hold for several interval x threshold periods: a listener alone must not clear the timeout.
    hold_end = time.monotonic() + _HOLD_S
    while True:
        still_blocked = _health(elb, blocked)
        assert set(still_blocked) == set(backend_ips) and verdicts(still_blocked) == {
            ("Target.Timeout", "Request timed out")
        } and {v["State"] for v in still_blocked.values()} == {"unhealthy"}, (
            f"targets behind a closed security group port turned {still_blocked!r} once a listener existed"
        )
        if time.monotonic() > hold_end:
            break
        time.sleep(2)
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 82, "ToPort": 82, "IpRanges": [{"CidrIp": _CIDR}],
    }])
    opened = _until(ctx, lambda: _health(elb, blocked), settled("healthy"), "blocked targets healthy once 82 opens")
    assert verdicts(opened) == {(None, None)}, f"targets on the opened port reported {opened!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
