"""describe-load-balancers-page-size-one-continues-with-next-marker."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-load-balancers-page-size-one-continues-with-next-marker"
GROUP = "pagination"
SERVICES = ["elbv2"]

_LB_ARN = re.compile(
    r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:loadbalancer/app/[A-Za-z0-9-]+/[0-9a-f]{16}$"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else min(cap, max(left - 10.0, 20.0))


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _lb_state(elb, arn: str) -> str:
    try:
        return elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]["Code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return "deleted"
        raise


def _delete_lb(ctx, elb, arn: str) -> None:
    """Wait out provisioning, delete, and wait until the load balancer reads not found."""
    state = _poll(lambda: _lb_state(elb, arn), lambda s: s != "provisioning",
                  "load balancer leaving provisioning", _budget(ctx, 420))
    if state == "deleted":
        return
    elb.delete_load_balancer(LoadBalancerArn=arn)
    _poll(lambda: _lb_state(elb, arn), lambda s: s == "deleted", "load balancer deletion",
          _budget(ctx, 300))


def _network_clear(ctx, ec2, elb, vpc: str, lb_arns: list) -> None:
    """Raise unless every load balancer is gone and its interfaces have left the VPC."""
    live = [(a, s) for a in lb_arns if (s := _lb_state(elb, a)) != "deleted"]
    if live:
        raise AssertionError(f"network {vpc} kept: load balancers still present {live!r}")

    def enis():
        return ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]

    _poll(enis, lambda found: not found, f"network interfaces leaving {vpc}", _budget(ctx, 480))


def _ec2_tags(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                           {"Key": "Name", "Value": name}]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeLoadBalancers with PageSize 1 returns one load balancer and a NextMarker; following
    each marker back as Marker visits both created ones exactly once and ends with no marker.
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-lbp-")
    lb_arns: list = []

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"a load balancer needs two zones; available zones were {zones!r}"

    vpc = ec2.create_vpc(CidrBlock="10.41.0.0/16",
                         TagSpecifications=[_ec2_tags("vpc", base)])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: (_network_clear(ctx, ec2, elb, vpc, lb_arns), ec2.delete_vpc(VpcId=vpc)))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.41.{i + 1}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[_ec2_tags("subnet", base)])["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: (_network_clear(ctx, ec2, elb, vpc, lb_arns),
                                      ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg = ec2.create_security_group(GroupName=base, Description="load balancer group, no ingress",
                                   VpcId=vpc, TagSpecifications=[_ec2_tags("security-group", base)])["GroupId"]
    ctx.on_cleanup(lambda: (_network_clear(ctx, ec2, elb, vpc, lb_arns),
                            ec2.delete_security_group(GroupId=sg)))

    names = sorted(f"{base}-{n}" for n in ("a", "b"))
    made = {}
    for name in names:
        lb = elb.create_load_balancer(
            Name=name, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
            Type="application", IpAddressType="ipv4", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["LoadBalancers"][0]
        arn = lb["LoadBalancerArn"]
        lb_arns.append(arn)
        ctx.on_cleanup(lambda a=arn: _delete_lb(ctx, elb, a))
        assert _LB_ARN.match(arn), f"CreateLoadBalancer returned an ARN of unexpected shape: {arn!r}"
        made[name] = arn

    # The unscoped listing spans the whole account: only the check's own entries are asserted.
    resp = elb.describe_load_balancers(PageSize=1)
    assert resp.get("NextMarker") is not None, (
        "PageSize 1 with at least two load balancers present ended on its first page, with no NextMarker"
    )
    own_pages = []
    seen = set()
    while True:
        page = [(x["LoadBalancerName"], x["LoadBalancerArn"]) for x in resp["LoadBalancers"] if x["LoadBalancerName"] in made]
        again = [entry for entry in page if entry in seen]
        assert not again, f"page {len(own_pages) + 1} returned an already listed entry again: {again!r}"
        seen.update(page)
        own_pages.append(page)
        if resp.get("NextMarker") is None:
            break
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"the listing had not ended after {len(own_pages)} pages when the time budget ran out")
        resp = elb.describe_load_balancers(PageSize=1, Marker=resp["NextMarker"])
    crowded = [page for page in own_pages if len(page) > 1]
    assert not crowded, f"a PageSize 1 page held more than one created load balancer: {crowded!r}"
    found = sorted(entry for page in own_pages for entry in page)
    assert found == sorted(made.items()), (
        f"following NextMarker to the last page found the created load balancers as {found!r}, "
        f"expected each exactly once: {sorted(made.items())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
