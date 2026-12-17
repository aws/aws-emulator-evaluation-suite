"""list-resolver-endpoints-item-matches-get-resolver-endpoint."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-endpoints-item-matches-get-resolver-endpoint"
GROUP = "resolver-endpoint"
SERVICES = ["route53resolver"]

_CIDR = "10.71.0.0/16"


def _ec2_tags(ctx, kind: str, prefix: str) -> list[dict]:
    return [{
        "ResourceType": kind,
        "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": ctx.unique_name(prefix)}],
    }]


def _delete_network_piece(ec2, op: str, eni_filter: str | None, **ident) -> None:
    """Delete a subnet, group or VPC once Resolver's network interfaces have left it."""
    deadline = time.monotonic() + 600
    for attempt in range(40):
        if eni_filter:
            enis = ec2.describe_network_interfaces(
                Filters=[{"Name": eni_filter, "Values": list(ident.values())}]
            )["NetworkInterfaces"]
            if enis and time.monotonic() < deadline:
                time.sleep(min(2 * (attempt + 1), 15))
                continue
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(min(2 * (attempt + 1), 15))
    raise AssertionError(f"{op} {ident!r} did not complete within its teardown window")


def _delete_endpoint(r53r, endpoint_id: str) -> None:
    """Delete the endpoint and wait until it is gone, so its network can be removed after it."""
    try:
        r53r.delete_resolver_endpoint(ResolverEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 600
    pause = 2.0
    while True:
        try:
            r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the resolver endpoint was still readable 600 s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _listed(r53r, vpc_id: str) -> list[dict]:
    items: list[dict] = []
    for page in r53r.get_paginator("list_resolver_endpoints").paginate(
        Filters=[{"Name": "HostVPCId", "Values": [vpc_id]}]
    ):
        items.extend(page["ResolverEndpoints"])
    return items


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For an operational inbound endpoint, the ListResolverEndpoints item for its VPC carries
    every member GetResolverEndpoint returns, each with the same value.
    """
    r53r = ctx.client("route53resolver")
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=_ec2_tags(ctx, "vpc", "sim2real-r53r-vpc-")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_network_piece(ec2, "delete_vpc", None, VpcId=v))

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"region {ctx.region} offers {len(zones)} available zone(s); two are needed"
    subnet_ids = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.71.{i}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=_ec2_tags(ctx, "subnet", "sim2real-r53r-sn-"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_network_piece(ec2, "delete_subnet", "subnet-id", SubnetId=s))
        subnet_ids.append(sid)

    sg_id = ec2.create_security_group(
        VpcId=vpc_id,
        GroupName=ctx.unique_name("sim2real-r53r-sg-"),
        Description="sim2real resolver endpoint group",
        TagSpecifications=_ec2_tags(ctx, "security-group", "sim2real-r53r-sg-"),
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _delete_network_piece(ec2, "delete_security_group", "group-id", GroupId=g))

    name = ctx.unique_name("sim2real-r53r-ep-")
    endpoint_id = r53r.create_resolver_endpoint(
        CreatorRequestId=ctx.unique_name("sim2real-r53r-req-"),
        Name=name,
        SecurityGroupIds=[sg_id],
        Direction="INBOUND",
        IpAddresses=[{"SubnetId": s} for s in subnet_ids],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverEndpoint"]["Id"]
    ctx.on_cleanup(lambda e=endpoint_id: _delete_endpoint(r53r, e))
    assert re.fullmatch(r"rslvr-in-[0-9a-f]+", endpoint_id), (
        f"CreateResolverEndpoint returned an inbound endpoint Id shaped {endpoint_id[:9]!r}..."
    )

    deadline = time.monotonic() + 900
    pause = 2.0
    while True:
        got = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]
        if got["Status"] not in ("CREATING", "UPDATING") or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert got["Status"] == "OPERATIONAL", f"the endpoint settled in status {got['Status']!r}"

    # The list is a second view of the same write, so both reads are repeated until they agree.
    deadline = time.monotonic() + 120
    while True:
        got = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]
        items = _listed(r53r, vpc_id)
        item = items[0] if len(items) == 1 else {}
        if item == got or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [i["Id"] for i in items] == [endpoint_id], (
        f"ListResolverEndpoints for the endpoint's VPC returned {len(items)} item(s), expected only it"
    )
    differing = sorted(k for k in set(item) | set(got) if item.get(k) != got.get(k))
    assert not differing, (
        "the list item and GetResolverEndpoint disagree on "
        + ", ".join(f"{k}: list {item.get(k)!r} vs get {got.get(k)!r}" for k in differing)
    )
    for member in ("Arn", "CreationTime", "CreatorRequestId", "Direction", "HostVPCId", "Id",
                   "IpAddressCount", "ModificationTime", "Name", "SecurityGroupIds", "Status"):
        assert member in got, f"GetResolverEndpoint omitted {member}; it returned {sorted(got)!r}"
    assert got["Name"] == name and got["HostVPCId"] == vpc_id and got["IpAddressCount"] == 2, (
        f"the endpoint reads Name {got['Name']!r}, VPC match {got['HostVPCId'] == vpc_id}, "
        f"{got['IpAddressCount']!r} addresses"
    )
    assert got["SecurityGroupIds"] == [sg_id], "the endpoint does not carry its security group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
