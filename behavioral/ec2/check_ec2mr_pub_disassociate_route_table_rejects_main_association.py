"""ec2mr-pub-disassociate-route-table-rejects-main-association."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-pub-disassociate-route-table-rejects-main-association"
GROUP = "route-table-association-branches"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The VPC's main route-table association can never be disassociated; an explicit one can.

    The identical call on an explicit association succeeds, reverting the subnet to main-table
    governance, invisible to the `association.subnet-id` filter.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.194.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    main_tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"]
    assert len(main_tables) == 1, (
        f"a new VPC must have exactly one main route table, {vpc!r} reports "
        f"{[t['RouteTableId'] for t in main_tables]!r}"
    )
    main_rows = [a for a in main_tables[0]["Associations"] if a.get("Main")]
    assert len(main_rows) == 1, (
        f"the main table {main_tables[0]['RouteTableId']!r} should hold exactly one Main=True "
        f"association, it holds {main_tables[0]['Associations']!r}"
    )
    main_assoc_id = main_rows[0]["RouteTableAssociationId"]

    az = _usable_az(ec2)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.194.1.0/24", AvailabilityZone=az,
                              TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, subnet))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tags("route-table", name))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, rtb))
    explicit_assoc_id = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]

    # --- break exactly one thing: disassociate the MAIN association --------------------------- #
    got = _error(lambda: ec2.disassociate_route_table(AssociationId=main_assoc_id))
    expected = ("InvalidParameterValue",
                f"cannot disassociate the main route table association {main_assoc_id}")
    assert got == expected, (
        f"DisassociateRouteTable on the main association {main_assoc_id!r} returned {got!r}, "
        f"expected {expected!r}"
    )

    # --- the effect is ABSENT: the VPC still has exactly one main table ----------------------- #
    still = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"]
    assert len(still) == 1, (
        f"VPC {vpc!r} has {len(still)} main route tables after the rejected disassociate, expected 1"
    )
    survivors = [a["RouteTableAssociationId"] for a in still[0]["Associations"] if a.get("Main")]
    assert survivors == [main_assoc_id], (
        f"the main association is now {survivors!r}, expected the original {main_assoc_id!r} to "
        f"survive a REJECTED disassociate"
    )

    # --- the positive control: the explicit association IS removable -------------------------- #
    assert _tables_for_subnet(ec2, subnet) == [rtb], (
        f"subnet {subnet!r} should resolve to {rtb!r} before the control disassociate, it resolves "
        f"to {_tables_for_subnet(ec2, subnet)!r}"
    )
    ec2.disassociate_route_table(AssociationId=explicit_assoc_id)
    assert _tables_for_subnet(ec2, subnet) == [], (
        f"subnet {subnet!r} still resolves to {_tables_for_subnet(ec2, subnet)!r} after its explicit "
        f"association was removed — it should fall back to the main table, which the subnet-id "
        f"filter cannot see"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _tables_for_subnet(ec2, subnet: str) -> list[str]:
    return sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"])


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """Derived from both catalogues, never omitted and never hardcoded."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _drop_rt(ctx, rtb: str) -> None:
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        for t in ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]:
            for a in t.get("Associations") or []:
                if not a.get("Main"):
                    ec2.disassociate_route_table(AssociationId=a["RouteTableAssociationId"])
        ec2.delete_route_table(RouteTableId=rtb)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
            raise


def _drop_subnet(ctx, subnet: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2").delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_vpc(ctx, vpc: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
