"""ecsnt-alb-in-a-single-zone-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-alb-in-a-single-zone-rejected"
GROUP = "alb-scheme"
SERVICES = ['ec2', 'elbv2']

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and groups.
_TEARDOWN_DEADLINE_S = 480
_VPC_CIDR = "10.0.0.0/16"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An internal ALB given one isolated subnet is refused ValidationError and creates nothing;
    given the subnets of two zones it is accepted and reports back each zone's own subnet."""
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-ecsnt-")
    net = _isolated_network(ctx, tok)
    sg = _alb_sg(ctx, tok, net["vpc"])
    one = f"{tok}-1"
    ctx.on_cleanup(lambda: _delete_lb_named(ctx, one))  # net BEFORE the attempt
    want = ("ValidationError", "At least two subnets in two different Availability Zones must be "
                               "specified")
    got = _error(lambda: elb.create_load_balancer(
        Name=one, Subnets=net["subnets"][:1], SecurityGroups=[sg], Scheme="internal",
        Type="application"))
    assert got == want, f"one zone: {got!r}, expected {want!r}"
    assert _lb_arns(ctx, one) == [], "the refused create left a load balancer"
    lb = _internal_alb(ctx, tok, net["subnets"], sg)
    zones = {z["ZoneName"]: z["SubnetId"] for z in lb["AvailabilityZones"]}
    subnets = ctx.client("ec2").describe_subnets(SubnetIds=net["subnets"])["Subnets"]
    assert zones == {s["AvailabilityZone"]: s["SubnetId"] for s in subnets}, f"zones: {zones!r}"


def _lb_arns(ctx, name: str) -> list[str]:
    try:
        lbs = ctx.client("elbv2").describe_load_balancers(Names=[name])["LoadBalancers"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return []
        raise
    return [lb["LoadBalancerArn"] for lb in lbs]


def _delete_lb_named(ctx, name: str) -> None:
    for arn in _lb_arns(ctx, name):
        _retry_teardown(lambda a=arn: ctx.client("elbv2").delete_load_balancer(LoadBalancerArn=a),
                        f"load balancer {arn}", codes=())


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
    """Tag at create, in the same call."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
