"""describe-listeners-page-size-one-continues-with-next-marker."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-listeners-page-size-one-continues-with-next-marker"
GROUP = "pagination"
SERVICES = ["elbv2"]

_LISTENER_ARN = re.compile(
    r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:listener/app/[A-Za-z0-9-]+/[0-9a-f]{16}/[0-9a-f]{16}$"
)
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
    """DescribeListeners with PageSize 1 on a load balancer with two listeners returns one and a
    NextMarker; passing it back as Marker returns the other listener and no further marker.
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-lsp-")
    lb_arns: list = []

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"a load balancer needs two zones; available zones were {zones!r}"

    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/16",
                         TagSpecifications=[_ec2_tags("vpc", base)])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: (_network_clear(ctx, ec2, elb, vpc, lb_arns), ec2.delete_vpc(VpcId=vpc)))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.42.{i + 1}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[_ec2_tags("subnet", base)])["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: (_network_clear(ctx, ec2, elb, vpc, lb_arns),
                                      ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg = ec2.create_security_group(GroupName=base, Description="load balancer group, no ingress",
                                   VpcId=vpc, TagSpecifications=[_ec2_tags("security-group", base)])["GroupId"]
    ctx.on_cleanup(lambda: (_network_clear(ctx, ec2, elb, vpc, lb_arns),
                            ec2.delete_security_group(GroupId=sg)))

    lb_arn = elb.create_load_balancer(
        Name=base, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
        Type="application", IpAddressType="ipv4", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    lb_arns.append(lb_arn)
    ctx.on_cleanup(lambda: _delete_lb(ctx, elb, lb_arn))
    assert _LB_ARN.match(lb_arn), f"CreateLoadBalancer returned an ARN of unexpected shape: {lb_arn!r}"

    ports = {}
    for port in (8080, 8081):
        arn = elb.create_listener(
            LoadBalancerArn=lb_arn, Protocol="HTTP", Port=port,
            DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
                "StatusCode": "204", "ContentType": "text/plain"}}],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Listeners"][0]["ListenerArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elb.delete_listener(ListenerArn=a), "ListenerNotFound"))
        assert _LISTENER_ARN.match(arn), f"CreateListener returned an ARN of unexpected shape: {arn!r}"
        ports[arn] = port

    first = elb.describe_listeners(LoadBalancerArn=lb_arn, PageSize=1)
    page1 = [(ls["ListenerArn"], ls["Port"]) for ls in first["Listeners"]]
    assert len(page1) == 1, f"PageSize 1 returned {len(page1)} listeners: {page1!r}"
    marker = first.get("NextMarker")
    assert isinstance(marker, str) and marker, (
        f"a full first page of a two-listener load balancer carried no NextMarker: {marker!r}"
    )
    assert ports.get(page1[0][0]) == page1[0][1], (
        f"first page holds {page1!r}, not one of the two created listeners"
    )

    second = elb.describe_listeners(LoadBalancerArn=lb_arn, PageSize=1, Marker=marker)
    page2 = [(ls["ListenerArn"], ls["Port"]) for ls in second["Listeners"]]
    assert len(page2) == 1, f"the continuation page returned {len(page2)} listeners: {page2!r}"
    assert page2[0] != page1[0], f"the continuation page repeated the first page's listener {page2!r}"
    assert dict(page1 + page2) == ports, (
        f"the two pages together hold {page1 + page2!r}, expected ports {sorted(ports.values())!r}"
    )
    assert "NextMarker" not in second, (
        f"the last page still carried a NextMarker: {second.get('NextMarker')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
