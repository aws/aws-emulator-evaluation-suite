"""ecsnt-modify-listener-onto-an-occupied-port-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-modify-listener-onto-an-occupied-port-rejected"
GROUP = "listener"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and group.
_TEARDOWN_DEADLINE_S = 480
_VPC_CIDR = "10.0.0.0/16"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyListener moving the 8080 listener onto port 80, which another listener of the same ALB
    holds, is refused ValidationError with both listeners unchanged; moving it to the free port
    8081 succeeds and keeps its forward action."""
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-ecsnt-")
    net = _isolated_network(ctx, tok)
    sg = _alb_sg(ctx, tok, net["vpc"])
    lb = _internal_alb(ctx, tok, net["subnets"], sg)["LoadBalancerArn"]
    tg_r = _ip_target_group(ctx, f"{tok}-r", net["vpc"])
    tg_b = _ip_target_group(ctx, f"{tok}-b", net["vpc"])
    rolling = _listener(ctx, lb, 80, tg_r)
    bluegreen = _listener(ctx, lb, 8080, tg_b)
    before = _listeners(ctx, lb)
    assert before == {rolling: (80, tg_r), bluegreen: (8080, tg_b)}, f"listeners: {before!r}"

    want = ("ValidationError", "Listener port '80' is already in use")
    got = _error(lambda: elb.modify_listener(ListenerArn=bluegreen, Port=80))
    assert got == want, f"moving 8080 onto the occupied port 80 was answered {got!r}, expected {want!r}"
    assert _listeners(ctx, lb) == before, f"the refused move changed a listener: {_listeners(ctx, lb)!r}"

    elb.modify_listener(ListenerArn=bluegreen, Port=8081)
    after = _listeners(ctx, lb)
    assert after == {rolling: (80, tg_r), bluegreen: (8081, tg_b)}, (
        f"the move to the free port 8081 should keep the listener and its action: {after!r}")


def _listeners(ctx, lb: str) -> dict[str, tuple[int, str]]:
    """{listener ARN: (port, default forward target group)} read through DescribeListeners."""
    ls = ctx.client("elbv2").describe_listeners(LoadBalancerArn=lb)["Listeners"]
    return {x["ListenerArn"]: (x["Port"], x["DefaultActions"][0]["TargetGroupArn"]) for x in ls}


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
