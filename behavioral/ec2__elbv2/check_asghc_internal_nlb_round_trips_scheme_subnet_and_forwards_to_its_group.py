"""asghc-internal-nlb-round-trips-scheme-subnet-and-forwards-to-its-group."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-internal-nlb-round-trips-scheme-subnet-and-forwards-to-its-group"
GROUP = "representation"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (measured: 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

#: An internal NLB leaves `provisioning` in about two minutes (measured: 117 s).
_NLB_DEADLINE_S = 600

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
    """An internal NLB round-trips its type, scheme and one subnet, and reports no security
    groups. Once its listener forwards to a target group, DescribeTargetGroups names the NLB
    back, where it named none before the listener existed.
    """
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    tg = _target_group(ctx, tok, net["vpc"])
    lb = _nlb(ctx, tok, net["subnet"])
    assert elb.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0][
        "LoadBalancerArns"] == [], "the group names an NLB before any listener exists"
    listener = _listener(ctx, lb, tg)

    d = elb.describe_load_balancers(LoadBalancerArns=[lb])["LoadBalancers"][0]
    got = {"Type": d["Type"], "Scheme": d["Scheme"], "VpcId": d["VpcId"],
           "IpAddressType": d["IpAddressType"],
           "zones": [(z["ZoneName"], z["SubnetId"]) for z in d["AvailabilityZones"]]}
    want = {"Type": "network", "Scheme": "internal", "VpcId": net["vpc"],
            "IpAddressType": "ipv4", "zones": [(net["az"], net["subnet"])]}
    assert got == want, f"NLB round-trip: got {got!r}, want {want!r}"
    assert "SecurityGroups" not in d, f"an NLB created without SGs reports some: {d.get('SecurityGroups')!r}"

    ls = elb.describe_listeners(ListenerArns=[listener])["Listeners"][0]
    assert (ls["Port"], ls["Protocol"], ls["DefaultActions"][0]["Type"],
            ls["DefaultActions"][0]["TargetGroupArn"]) == (44300, "TCP", "forward", tg), (
        f"listener round-trip: {ls!r}")
    assert elb.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"][0][
        "LoadBalancerArns"] == [lb], "the group does not name the NLB its listener forwards from"
    # The NLB's interface is created while it provisions; poll for it to exist, then assert it.
    enis = _poll(lambda: ec2.describe_network_interfaces(Filters=[
        {"Name": "subnet-id", "Values": [net["subnet"]]},
        {"Name": "interface-type", "Values": ["network_load_balancer"]}])["NetworkInterfaces"],
        bool, timeout_s=_NLB_DEADLINE_S, interval_s=5.0, description="the NLB's ENI exists")
    assert len(enis) == 1 and enis[0]["Description"].endswith(lb.split("loadbalancer/", 1)[1]), (
        f"the NLB should own one ENI in its subnet: {[(e['NetworkInterfaceId'], e['Description']) for e in enis]!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    Returns only once the resource's own not-found code confirms it is gone; raises everything
    else, including a dependency that has not released by the deadline.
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


def _nlb(ctx, name: str, subnet: str) -> str:
    """An internal NLB in the one subnet. Its cleanup waits until the NLB no longer describes,
    so the subnet's teardown is not spent retrying against the NLB's ENI."""
    elb = ctx.client("elbv2")
    arn = elb.create_load_balancer(Name=name, Type="network", Scheme="internal",
                                   Subnets=[subnet],
                                   Tags=[{"Key": "sim2real", "Value": "asghc"}]
                                   )["LoadBalancers"][0]["LoadBalancerArn"]

    def _delete() -> None:
        _retry_teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn), f"nlb {arn}")
        _poll(lambda: _lb_gone(ctx, arn), bool, timeout_s=180.0, interval_s=5.0,
              description=f"nlb {arn} gone")

    ctx.on_cleanup(_delete)
    return arn


def _lb_gone(ctx, arn: str) -> bool:
    try:
        ctx.client("elbv2").describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "LoadBalancerNotFound"
    return False


def _listener(ctx, lb: str, tg: str) -> str:
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb, Port=44300, Protocol="TCP",
                              DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}]
                              )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_listener(ListenerArn=arn),
                                           f"listener {arn}"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
