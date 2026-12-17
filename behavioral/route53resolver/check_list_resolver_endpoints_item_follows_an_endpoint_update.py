"""list-resolver-endpoints-item-follows-an-endpoint-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-endpoints-item-follows-an-endpoint-update"
GROUP = "resolver-endpoint"
SERVICES = ["route53resolver"]

_NET = "10.88.0.0/16"
_SETTLING = ("CREATING", "UPDATING")


def _ec2_tagging(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _retire_network(ec2, delete: str, **ident) -> None:
    """Delete one VPC piece, waiting out the interfaces Resolver is still releasing from it."""
    pause = 2.0
    for attempt in range(10):
        try:
            getattr(ec2, delete)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _retire_endpoint(r53r, endpoint_id: str) -> None:
    """Delete the endpoint and read until it is gone, so the network under it can go after."""
    try:
        r53r.delete_resolver_endpoint(ResolverEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + 600
    pause = 2.0
    while True:
        try:
            r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError("the endpoint still read back 600 s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _steady(r53r, endpoint_id: str, budget_s: float) -> dict:
    """GetResolverEndpoint read until the endpoint leaves CREATING and UPDATING."""
    until = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]
        if seen["Status"] not in _SETTLING:
            return seen
        if time.monotonic() > until:
            raise AssertionError(f"the endpoint was still {seen['Status']!r} after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _items_in(r53r, vpc_id: str) -> list[dict]:
    found: list[dict] = []
    pages = r53r.get_paginator("list_resolver_endpoints").paginate(
        Filters=[{"Name": "HostVPCId", "Values": [vpc_id]}]
    )
    for page in pages:
        found.extend(page["ResolverEndpoints"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After UpdateResolverEndpoint renames an inbound endpoint and changes its protocols, the
    ListResolverEndpoints item agrees with GetResolverEndpoint on every member, new values included.
    """
    r53r = ctx.client("route53resolver")
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    budget = 900.0 if left is None else max(60.0, min(900.0, (left - 700.0) / 2))

    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_ec2_tagging("vpc", ctx.unique_name("sim2real-epupd-vpc-")))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _retire_network(ec2, "delete_vpc", VpcId=v))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"{ctx.region} has {len(zones)} available zone(s); the endpoint needs two"
    subnets = []
    for octet, zone in ((10, zones[0]), (20, zones[1])):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.88.{octet}.0/24", AvailabilityZone=zone,
            TagSpecifications=_ec2_tagging("subnet", ctx.unique_name("sim2real-epupd-sn-")),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retire_network(ec2, "delete_subnet", SubnetId=s))
        subnets.append(sid)
    sg_id = ec2.create_security_group(
        VpcId=vpc_id, GroupName=ctx.unique_name("sim2real-epupd-sg-"),
        Description="sim2real inbound resolver endpoint",
        TagSpecifications=_ec2_tagging("security-group", ctx.unique_name("sim2real-epupd-sg-")),
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _retire_network(ec2, "delete_security_group", GroupId=g))

    first_name = ctx.unique_name("sim2real-epupd-a-")[:64]
    endpoint_id = r53r.create_resolver_endpoint(
        CreatorRequestId=ctx.unique_name("sim2real-epupd-req-"),
        Name=first_name, SecurityGroupIds=[sg_id], Direction="INBOUND",
        IpAddresses=[{"SubnetId": s} for s in subnets], Protocols=["Do53"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverEndpoint"]["Id"]
    ctx.on_cleanup(lambda e=endpoint_id: _retire_endpoint(r53r, e))
    assert re.fullmatch(r"rslvr-in-[0-9a-f]+", endpoint_id), f"the inbound endpoint id reads {endpoint_id!r}"
    created = _steady(r53r, endpoint_id, budget)
    assert created["Status"] == "OPERATIONAL", f"the new endpoint settled as {created['Status']!r}"
    assert created["Protocols"] == ["Do53"], f"the new endpoint carries protocols {created['Protocols']!r}"

    second_name = ctx.unique_name("sim2real-epupd-b-")[:64]
    r53r.update_resolver_endpoint(ResolverEndpointId=endpoint_id, Name=second_name, Protocols=["Do53", "DoH"])
    updated = _steady(r53r, endpoint_id, budget)
    assert updated["Status"] == "OPERATIONAL", f"the updated endpoint settled as {updated['Status']!r}"
    assert updated["Name"] == second_name, f"GetResolverEndpoint names it {updated['Name']!r}, not {second_name!r}"
    assert sorted(updated["Protocols"]) == ["Do53", "DoH"], f"the update left protocols {updated['Protocols']!r}"
    assert updated["CreationTime"] == created["CreationTime"], (
        f"the update moved CreationTime from {created['CreationTime']!r} to {updated['CreationTime']!r}"
    )
    assert updated["ModificationTime"] > created["ModificationTime"], (
        f"ModificationTime did not advance: {created['ModificationTime']!r} then {updated['ModificationTime']!r}"
    )

    # The list is a second view of the update, so the pair is read again until it agrees.
    until = time.monotonic() + 120
    while True:
        single = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]
        items = _items_in(r53r, vpc_id)
        if (len(items) == 1 and items[0] == single) or time.monotonic() > until:
            break
        time.sleep(2)
    assert [i["Id"] for i in items] == [endpoint_id], (
        f"ListResolverEndpoints for the endpoint's VPC answered {len(items)} item(s), expected the one endpoint"
    )
    apart = sorted(k for k in set(items[0]) | set(single) if items[0].get(k) != single.get(k))
    assert not apart, f"after the update the list item and GetResolverEndpoint differ on {apart!r}"
    assert items[0]["Name"] == second_name and sorted(items[0]["Protocols"]) == ["Do53", "DoH"], (
        f"the list item reads Name={items[0]['Name']!r} Protocols={items[0]['Protocols']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
