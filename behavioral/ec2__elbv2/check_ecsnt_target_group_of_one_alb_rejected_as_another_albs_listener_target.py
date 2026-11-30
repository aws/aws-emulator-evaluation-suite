"""ecsnt-target-group-of-one-alb-rejected-as-another-albs-listener-target."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-target-group-of-one-alb-rejected-as-another-albs-listener-target"
GROUP = "listener"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: the ALBs' ENIs before their subnets and group.
_TEARDOWN_DEADLINE_S = 480
_VPC_CIDR = "10.0.0.0/16"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ALB target group already forwarded to by one load balancer is refused as a second ALB's
    listener target with TargetGroupAssociationLimit, leaving the second ALB without that listener;
    once the first ALB's listener is deleted the identical CreateListener succeeds."""
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-ecsnt-")
    net = _isolated_network(ctx, tok)
    sg = _alb_sg(ctx, tok, net["vpc"])
    lb_a = _internal_alb(ctx, f"{tok}-a", net["subnets"], sg)["LoadBalancerArn"]
    lb_b = _internal_alb(ctx, f"{tok}-b", net["subnets"], sg)["LoadBalancerArn"]
    tg = _ip_target_group(ctx, f"{tok}-r", net["vpc"])
    own = _ip_target_group(ctx, f"{tok}-o", net["vpc"])
    first = _listener(ctx, lb_a, 80, tg)
    control = _listener(ctx, lb_b, 8080, own)  # positive control: the second ALB takes a listener
    assert _lb_arns(ctx, tg) == [lb_a], f"the group's load balancers: {_lb_arns(ctx, tg)!r}"

    def second():
        return elb.create_listener(LoadBalancerArn=lb_b, Port=80, Protocol="HTTP",
                                   DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])

    want = ("TargetGroupAssociationLimit",
            f"The following target groups cannot be associated with more than one load balancer: {tg}")
    got = _error(second)
    assert got == want, f"the second ALB's listener on the shared group was answered {got!r}, expected {want!r}"
    ports = _ports(ctx, lb_b)
    assert ports == {8080: control}, f"the refused create left a listener on the second ALB: {ports!r}"
    assert _lb_arns(ctx, tg) == [lb_a], f"the refusal changed the group's association: {_lb_arns(ctx, tg)!r}"

    elb.delete_listener(ListenerArn=first)
    _poll(lambda: _lb_arns(ctx, tg), lambda arns: arns == [],
          description="the group to report no load balancer after its listener is deleted")
    moved = second()["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_listener(ListenerArn=moved),
                                           f"listener {moved}", codes=()))
    assert _ports(ctx, lb_b) == {80: moved, 8080: control}, f"second ALB listeners: {_ports(ctx, lb_b)!r}"
    assert _lb_arns(ctx, tg) == [lb_b], f"the freed group should follow the second ALB: {_lb_arns(ctx, tg)!r}"


def _lb_arns(ctx, tg: str) -> list[str]:
    """The load balancers DescribeTargetGroups reports for the group."""
    out = ctx.client("elbv2").describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0]
    return sorted(out["LoadBalancerArns"])


def _ports(ctx, lb: str) -> dict[int, str]:
    """{port: listener ARN} of the load balancer, read through DescribeListeners."""
    ls = ctx.client("elbv2").describe_listeners(LoadBalancerArn=lb)["Listeners"]
    return {x["Port"]: x["ListenerArn"] for x in ls}


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a dependent is still releasing (an ALB ENI).

    A failure raises; a NotFound is success because the resource is already gone.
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
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5)


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call, so a leaked EC2 resource stays identifiable by its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ecsnt"}]}]


def _azs(ctx, n: int = 2) -> list[str]:
    """n available, plain availability zones (an ALB needs two)."""
    zones = sorted(z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region offers {zones!r}, the check needs {n} zones"
    return zones[:n]


def _isolated_network(ctx, tok: str, *, cidr: str = _VPC_CIDR, n: int = 2) -> dict:
    """The stack's VPC: one /24 isolated subnet per zone, no IGW, no NAT, no endpoint."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    base = cidr.split(".")
    subnets = []
    for i, az in enumerate(_azs(ctx, n)):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"{base[0]}.{base[1]}.{i}.0/24", AvailabilityZone=az,
            TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sub: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=s),
                                                     f"subnet {s}"))
        subnets.append(sub)
    return {"vpc": vpc, "subnets": subnets}


def _alb_sg(ctx, tok: str, vpc: str) -> str:
    """The ALB's security group; no ingress is needed, nothing connects to it."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=f"{tok}-alb",
                                   Description="Security group for Application Load Balancer",
                                   VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
    return sg


def _internal_alb(ctx, name: str, subnets: list[str], sg: str) -> dict:
    """The stack's ALB: internal, in the isolated subnets."""
    elb = ctx.client("elbv2")
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme="internal", Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "ecsnt"}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn),
                                           f"load balancer {arn}", codes=()))
    return lb


def _ip_target_group(ctx, name: str, vpc: str) -> str:
    """The stack's target group: HTTP 80, IP targets, health check on `/`."""
    elb = ctx.client("elbv2")
    arn = elb.create_target_group(Name=name, Protocol="HTTP", Port=80, VpcId=vpc,
                                  TargetType="ip", HealthCheckEnabled=True, HealthCheckPath="/",
                                  HealthCheckProtocol="HTTP",
                                  Tags=[{"Key": "sim2real", "Value": "ecsnt"}],
                                  )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


def _listener(ctx, lb: str, port: int, tg: str) -> str:
    """An HTTP listener forwarding to tg; deleted before its target group (LIFO)."""
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb, Port=port, Protocol="HTTP",
                              DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
                              )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_listener(ListenerArn=arn),
                                           f"listener {arn}", codes=()))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
