"""ecsnt-internal-alb-listeners-forward-each-port-to-its-own-target-group."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-internal-alb-listeners-forward-each-port-to-its-own-target-group"
GROUP = "listener"
SERVICES = ['ec2', 'elbv2']

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and groups.
_TEARDOWN_DEADLINE_S = 480


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An internal ALB's two listeners (80, 8080), each given only a TargetGroupArn, expand that
    shorthand into a weight-1 ForwardConfig with stickiness off, derive a default rule forwarding
    to their own group, and each group then reports the ALB as its one load balancer."""
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-ecsnt-")
    net = _isolated_network(ctx, tok)
    sg = _http_sg(ctx, tok, net["vpc"], "alb", "Security group for Application Load Balancer")
    lb = _internal_alb(ctx, tok, net["subnets"], sg)["LoadBalancerArn"]
    tgs = {80: _ip_target_group(ctx, f"{tok}-r", net["vpc"]),
           8080: _ip_target_group(ctx, f"{tok}-b", net["vpc"])}
    arns = {port: _listener(ctx, lb, port, tg) for port, tg in tgs.items()}
    for port, tg in tgs.items():
        ls = elb.describe_listeners(ListenerArns=[arns[port]])["Listeners"][0]
        assert (ls["Port"], ls["Protocol"]) == (port, "HTTP"), f"listener: {ls!r}"
        assert len(ls["DefaultActions"]) == 1, f"actions: {ls['DefaultActions']!r}"
        act = ls["DefaultActions"][0]
        assert (act["Type"], act["TargetGroupArn"]) == ("forward", tg), f"action: {act!r}"
        fwd = act["ForwardConfig"]
        assert fwd["TargetGroups"] == [{"TargetGroupArn": tg, "Weight": 1}], f"forward: {fwd!r}"
        assert fwd["TargetGroupStickinessConfig"]["Enabled"] is False, f"stickiness: {fwd!r}"
        rules = elb.describe_rules(ListenerArn=arns[port])["Rules"]
        assert [(r["IsDefault"], r["Actions"][0]["TargetGroupArn"]) for r in rules] == [(True, tg)], (
            f"port {port} rules: {rules!r}")
    lbs = {t["TargetGroupArn"]: t["LoadBalancerArns"] for t in elb.describe_target_groups(
        TargetGroupArns=list(tgs.values()))["TargetGroups"]}
    assert lbs == {tg: [lb] for tg in tgs.values()}, f"target group links: {lbs!r}"


_VPC_CIDR = "10.0.0.0/16"


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ALB's ENI). A NotFound is
    success: the resource is already gone. Raises on any other code, or once the deadline passes,
    so a failed delete is never reported clean.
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
                raise AssertionError(f"{what}: {code}: {exc}") from exc
        time.sleep(5)


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ecsnt"}]}]


def _azs(ctx, n: int = 2) -> list[str]:
    """n available, plain availability zones (an ALB needs two)."""
    zones = sorted(z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region offers {zones!r}, the carve needs {n} zones"
    return zones[:n]


def _isolated_network(ctx, tok: str, *, cidr: str = _VPC_CIDR, n: int = 2) -> dict:
    """The stack's VPC: one /24 PRIVATE_ISOLATED subnet per zone, no IGW, no NAT, no endpoint."""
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


def _http_sg(ctx, tok: str, vpc: str, suffix: str, description: str) -> str:
    """One of the stack's two groups: TCP 80 from the runner's own egress, all outbound."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=f"{tok}-{suffix}", Description=description,
                                   VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": c, "Description": "Allow HTTP traffic"}
                     for c in ctx.ingress_cidrs()]}])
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
