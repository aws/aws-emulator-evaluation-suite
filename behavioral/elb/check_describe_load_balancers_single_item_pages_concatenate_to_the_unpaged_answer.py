"""describe-load-balancers-single-item-pages-concatenate-to-the-unpaged-answer."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-load-balancers-single-item-pages-concatenate-to-the-unpaged-answer"
GROUP = "pagination"
SERVICES = ["elb"]

_MARK = [{"Key": "sim2real", "Value": "elb-paging"}]
_LB_COUNT = 3


def _swallow_missing(call, *missing: str):
    """Run one teardown call; only the resource's own not-found codes count as already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _wait_vpc_free_of_interfaces(ec2, vpc_id: str, budget_s: float = 420.0) -> None:
    """Load balancer nodes leave their interfaces behind briefly after deletion; wait them out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} interface(s) still in the VPC after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _own_network(ctx):
    """A tagged VPC with one subnet and one security group; teardown waits for interfaces."""
    ec2 = ctx.client("ec2")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _MARK}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _MARK}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}")
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pgsg-"), Description="sim2real paging check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MARK}])["GroupId"]
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), (
        f"CreateSecurityGroup returned GroupId {group_id!r}")
    ctx.on_cleanup(lambda: _wait_vpc_free_of_interfaces(ec2, vpc_id))
    return subnet_id, group_id


def _delete_lb_and_wait(elb, name: str) -> None:
    _swallow_missing(lambda: elb.delete_load_balancer(LoadBalancerName=name), "LoadBalancerNotFound")
    deadline = time.monotonic() + 90
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"load balancer {name} still described 90 s after its delete")
        time.sleep(2)


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises, naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {str(result)[:300]!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Listing with PageSize=1 hands out one description per page and a NextMarker until the
    last page; the pages hold each own load balancer exactly once, as the unpaged listing does.
    Naming more load balancers than the page size is refused with ValidationError."""
    elb = ctx.client("elb")
    subnet_id, group_id = _own_network(ctx)

    names = []
    for _ in range(_LB_COUNT):
        name = ctx.unique_name("sim2real-pg-")
        elb.create_load_balancer(
            LoadBalancerName=name, Scheme="internal", Subnets=[subnet_id],
            SecurityGroups=[group_id], Tags=_MARK,
            Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 7001,
                        "InstanceProtocol": "TCP", "InstancePort": 7001}])
        ctx.on_cleanup(lambda n=name: _delete_lb_and_wait(elb, n))
        names.append(name)
    own = set(names)

    # Names that fit the page size are described in one page; one name more than it is refused.
    fitting = elb.describe_load_balancers(LoadBalancerNames=names, PageSize=_LB_COUNT)
    fitting_names = sorted(d["LoadBalancerName"] for d in fitting["LoadBalancerDescriptions"])
    assert fitting_names == sorted(names), (
        f"PageSize={_LB_COUNT} over the {_LB_COUNT} names described {fitting_names!r}")
    assert not fitting.get("NextMarker"), (
        f"a page holding every named load balancer still carried NextMarker "
        f"{fitting.get('NextMarker')!r}")
    small = _LB_COUNT - 1
    got = _refusal(lambda: elb.describe_load_balancers(LoadBalancerNames=names, PageSize=small))
    expected = ("ValidationError", "The number of input loadbalancers is too big. "
                f"Maximum allowed size is the specified page length {small}")
    assert got == expected, f"naming {_LB_COUNT} with PageSize={small} gave {got!r}, expected {expected!r}"

    unpaged = []
    for page in elb.get_paginator("describe_load_balancers").paginate():
        unpaged += [d["LoadBalancerName"] for d in page["LoadBalancerDescriptions"]]
    unpaged_own = sorted(n for n in unpaged if n in own)
    assert unpaged_own == sorted(names), (
        f"the unpaged listing held {unpaged_own!r} of the created {sorted(names)!r}")

    # Bound the walk by the unpaged listing, with room for load balancers created meanwhile.
    page_bound = 2 * len(unpaged) + _LB_COUNT
    pages = []
    marker = None
    while True:
        kwargs = {"PageSize": 1}
        if marker:
            kwargs["Marker"] = marker
        page = elb.describe_load_balancers(**kwargs)
        pages.append([d["LoadBalancerName"] for d in page["LoadBalancerDescriptions"]])
        marker = page.get("NextMarker")
        if not marker:
            break
        assert len(pages) < page_bound, (
            f"still paging after {len(pages)} pages; the unpaged listing held {len(unpaged)}")

    sizes = sorted({len(p) for p in pages})
    assert sizes == [1], f"PageSize=1 pages held {sizes!r} descriptions each"
    paged_own = sorted(n for p in pages for n in p if n in own)
    assert paged_own == unpaged_own, (
        f"the single-item pages held {paged_own!r}, the unpaged listing {unpaged_own!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
