"""associate-resolver-endpoint-ip-address-repeated-address-rejected."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-resolver-endpoint-ip-address-repeated-address-rejected"
GROUP = "resolver-endpoint"
SERVICES = ["route53resolver"]

_TAG = {"Key": "sim2real", "Value": "endpoint-ip-repeat"}
_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDRS = ["10.73.1.0/24", "10.73.2.0/24"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted, expected a refusal: {result!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = cap + 120.0 if left is None else left
    return time.monotonic() + max(10.0, min(cap, left - 120.0))


def _operational(ctx, r53, ep_id: str) -> dict:
    """The endpoint once its Status leaves CREATING/UPDATING; raises at the deadline."""
    deadline = _deadline(ctx, 600.0)
    while True:
        ep = r53.get_resolver_endpoint(ResolverEndpointId=ep_id)["ResolverEndpoint"]
        if ep["Status"] not in ("CREATING", "UPDATING"):
            return ep
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {ep['Status']!r} at the deadline")
        time.sleep(2)


def _delete_endpoint(r53, ep_id: str) -> None:
    """Delete the endpoint and wait until it reads as not found."""
    try:
        r53.delete_resolver_endpoint(ResolverEndpointId=ep_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 600.0
    while True:
        try:
            r53.get_resolver_endpoint(ResolverEndpointId=ep_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("resolver endpoint still present after its delete")
        time.sleep(2)


def _delete_once_free(ec2, op: str, **kwargs) -> None:
    """Delete a network piece, waiting out DependencyViolation while released ENIs detach."""
    for attempt in range(10):
        try:
            getattr(ec2, op)(**kwargs)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))


def _ips(r53, ep_id: str) -> list:
    pages = r53.get_paginator("list_resolver_endpoint_ip_addresses").paginate(
        ResolverEndpointId=ep_id)
    return [ip for page in pages for ip in page["IpAddresses"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One AssociateResolverEndpointIpAddress request adds exactly the one address it names;
    sending the same address again is refused with ResourceExistsException and adds nothing.
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53resolver")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers fewer than two available zones: {zones!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            _TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-epip-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_once_free(ec2, "delete_vpc", VpcId=v))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"vpc id {vpc_id!r}"

    subnets = []
    for cidr, zone in zip(_SUBNET_CIDRS, zones):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_once_free(ec2, "delete_subnet", SubnetId=s))
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), f"subnet id {sid!r}"
        subnets.append(sid)

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-epip-sg-"),
        Description="sim2real resolver endpoint address check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [_TAG]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _delete_once_free(ec2, "delete_security_group", GroupId=g))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg_id), f"security group id {sg_id!r}"

    ep_id = r53.create_resolver_endpoint(
        CreatorRequestId=ctx.unique_name("sim2real-epip-cr-"),
        Name=ctx.unique_name("sim2real-epip-ep-"),
        SecurityGroupIds=[sg_id],
        Direction="INBOUND",
        IpAddresses=[{"SubnetId": s} for s in subnets],
        Tags=[_TAG],
    )["ResolverEndpoint"]["Id"]
    ctx.on_cleanup(lambda e=ep_id: _delete_endpoint(r53, e))
    assert re.fullmatch(r"rslvr-in-[0-9a-f]+", ep_id), f"endpoint id {ep_id!r}"

    ep = _operational(ctx, r53, ep_id)
    assert (ep["Status"], ep["IpAddressCount"]) == ("OPERATIONAL", 2), (
        f"new endpoint settled as {ep['Status']!r} with {ep['IpAddressCount']!r} addresses"
    )
    before = {ip["Ip"] for ip in _ips(r53, ep_id)}
    assert len(before) == 2, f"new endpoint lists addresses {sorted(before)!r}"

    taken = {ipaddress.ip_address(ip) for ip in before}
    chosen = next(
        str(h) for h in list(ipaddress.ip_network(_SUBNET_CIDRS[0]).hosts())[20:]
        if h not in taken
    )
    address = {"SubnetId": subnets[0], "Ip": chosen}
    r53.associate_resolver_endpoint_ip_address(ResolverEndpointId=ep_id, IpAddress=address)
    ep = _operational(ctx, r53, ep_id)
    assert (ep["Status"], ep["IpAddressCount"]) == ("OPERATIONAL", 3), (
        f"after one associate the endpoint is {ep['Status']!r} with {ep['IpAddressCount']!r}"
    )
    grown = {ip["Ip"] for ip in _ips(r53, ep_id)}
    assert grown == before | {chosen}, (
        f"after adding {chosen!r} the endpoint lists {sorted(grown)!r}"
    )

    got = _refusal(lambda: r53.associate_resolver_endpoint_ip_address(
        ResolverEndpointId=ep_id, IpAddress=address))
    want = (
        "ResourceExistsException",
        f"[RSLVR-00407] The IP address \"{chosen}\" in subnet \"{subnets[0]}\" is already in use.",
    )
    assert got == want, f"repeat associate gave {got!r}, expected {want!r}"

    ep = _operational(ctx, r53, ep_id)
    assert ep["IpAddressCount"] == 3, (
        f"the refused repeat changed IpAddressCount to {ep['IpAddressCount']!r}"
    )
    after = {ip["Ip"] for ip in _ips(r53, ep_id)}
    assert after == grown, f"after the refused repeat the endpoint lists {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
