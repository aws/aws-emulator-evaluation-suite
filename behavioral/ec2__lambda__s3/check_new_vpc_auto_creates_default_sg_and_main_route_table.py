"""new-vpc-auto-creates-default-sg-and-main-route-table."""

from __future__ import annotations

import time


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "new-vpc-auto-creates-default-sg-and-main-route-table"
GROUP = "config-round-trip"
SERVICES = ['ec2', 'lambda', 's3']


# ===== helpers =====

_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, findable resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and printing [LEAK] for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run a teardown step, raising unless the target is already gone.

    Only the resource's own not-found code means the delete already happened elsewhere; anything
    else must raise so a failed delete cannot pass as clean.
    """
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise AssertionError(f"{what}: {exc}") from exc


def _own_vpc(ctx, cidr, subnet_cidr):
    """A throwaway VPC + subnet with an AZ DERIVED from what the region offers, plus cleanup.

    Never a hardcoded AZ: AZ names are per-account aliases for different physical zones, so the one
    that worked here is a different zone in the next account.
    """
    ec2 = ctx.client("ec2")
    spec = [{"ResourceType": "vpc", "Tags": _tags_kv()}]
    created = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=spec)["Vpc"]
    vpc_id = created["VpcId"]
    ctx.on_cleanup(lambda: _swallow(lambda: ec2.delete_vpc(VpcId=vpc_id), f"delete vpc {vpc_id}"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available AZ in {ctx.region}; describe_availability_zones returned {zones!r}"
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
                            TagSpecifications=[{"ResourceType": "subnet",
                                                "Tags": _tags_kv()}])["Subnet"]
    ctx.on_cleanup(lambda: _swallow(
        lambda: ec2.delete_subnet(SubnetId=sub["SubnetId"]), f"delete subnet {sub['SubnetId']}"))
    main = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    return {"vpc": vpc_id, "subnet": sub, "main_rtb": main[0] if main else "", "created": created}


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateVpc provisions a default security group and a main route table nobody asked for,
    each with the exact contents a launch into the VPC depends on."""
    ec2 = ctx.client("ec2")
    est = _own_vpc(ctx, "10.88.0.0/16", "10.88.1.0/24")
    vpc_id = est["vpc"]

    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    assert vpc["IsDefault"] is False, (
        f"a VPC the caller created reports IsDefault={vpc['IsDefault']!r}, expected False"
    )
    assert vpc["InstanceTenancy"] == "default", (
        f"InstanceTenancy reads {vpc['InstanceTenancy']!r}; nothing set it, so the 'default' "
        f"default must be present rather than absent"
    )
    assert vpc["DhcpOptionsId"].startswith("dopt-"), (
        f"a new VPC is associated with the account's default DHCP option set; it reports "
        f"DhcpOptionsId {vpc['DhcpOptionsId']!r}"
    )
    assert vpc["CidrBlockAssociationSet"][0]["CidrBlockState"]["State"] == "associated", (
        f"the primary CIDR association reads {vpc['CidrBlockAssociationSet']!r}, expected one "
        f"association in state 'associated'"
    )
    # MEASURED, and this one is an ASYMMETRY between two calls about one resource: CreateVpc returns
    # Ipv6CidrBlockAssociationSet as an empty list, and DescribeVpcs OMITS the key entirely. A first
    # attempt asserted the empty list here and died on a KeyError against real AWS. Both shapes mean
    # "no IPv6 block", and an emulator that answers one call with the other's shape is wrong in the
    # direction that makes a caller's `vpc["Ipv6CidrBlockAssociationSet"]` raise.
    assert "Ipv6CidrBlockAssociationSet" not in vpc, (
        f"DescribeVpcs must OMIT Ipv6CidrBlockAssociationSet for a VPC with no IPv6 block — it is "
        f"CreateVpc that returns the empty list. Describe returned "
        f"{vpc.get('Ipv6CidrBlockAssociationSet')!r} among keys {sorted(vpc)!r}"
    )
    created = est["created"]
    assert created.get("Ipv6CidrBlockAssociationSet") == [], (
        f"CreateVpc's own response must carry Ipv6CidrBlockAssociationSet as an empty list for a "
        f"VPC with no IPv6 block — the asymmetry with DescribeVpcs above only holds if THIS call "
        f"also behaves as claimed; it returned {created.get('Ipv6CidrBlockAssociationSet')!r} among "
        f"keys {sorted(created)!r}"
    )

    sgs = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
    assert len(sgs) == 1 and sgs[0]["GroupName"] == "default", (
        f"a new VPC comes with exactly one security group named 'default'; it holds {sgs!r}"
    )
    ingress = sgs[0]["IpPermissions"]
    assert len(ingress) == 1, (
        f"the default group's ingress must be exactly one rule; it reads {ingress!r}"
    )
    assert ingress[0]["IpProtocol"] == "-1", (
        f"the default group's ingress rule covers all protocols ('-1'); it reads "
        f"{ingress[0]['IpProtocol']!r}"
    )
    assert [p["GroupId"] for p in ingress[0]["UserIdGroupPairs"]] == [sgs[0]["GroupId"]], (
        f"the default group's ingress rule peers with ITSELF, which is what lets members talk to "
        f"each other; it reads {ingress[0]!r}"
    )
    assert ingress[0]["IpRanges"] == [], (
        f"the self-referencing ingress rule must carry no CIDR peer; it reads {ingress[0]!r}"
    )
    egress = sgs[0]["IpPermissionsEgress"]
    assert len(egress) == 1 and egress[0]["IpProtocol"] == "-1", (
        f"the default group's egress must be exactly one all-protocol rule; it reads {egress!r}"
    )
    assert [r["CidrIp"] for r in egress[0]["IpRanges"]] == ["0.0.0.0/0"], (
        f"the default egress rule allows everything outbound; it reads {egress[0]!r}"
    )

    rtbs = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
    assert len(rtbs) == 1, f"a new VPC comes with exactly one (main) route table; it holds {rtbs!r}"
    assert [a["Main"] for a in rtbs[0]["Associations"]] == [True], (
        f"the sole route table must be the MAIN one; its associations are "
        f"{rtbs[0]['Associations']!r}"
    )
    routes = rtbs[0]["Routes"]
    assert len(routes) == 1, (
        f"the main route table of a fresh VPC carries exactly the local route; it holds {routes!r}"
    )
    assert (routes[0]["GatewayId"], routes[0]["Origin"]) == ("local", "CreateRouteTable"), (
        f"the sole route must be the implicit local one, attributed to the table's own creation; "
        f"it reads {routes[0]!r}"
    )
    assert routes[0]["DestinationCidrBlock"] == vpc["CidrBlock"], (
        f"the local route's destination is the VPC's own CIDR; it reads "
        f"{routes[0]['DestinationCidrBlock']!r} against a VPC of {vpc['CidrBlock']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
