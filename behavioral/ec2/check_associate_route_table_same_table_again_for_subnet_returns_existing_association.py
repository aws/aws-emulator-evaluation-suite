"""associate-route-table-same-table-again-for-subnet-returns-existing-association."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-route-table-same-table-again-for-subnet-returns-existing-association"
GROUP = "route-table-association"
SERVICES = ["ec2"]

_NET = "10.72.0.0/16"
_SUBNET = "10.72.4.0/24"
_SECOND_SUBNET = "10.72.5.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _explicit_tables(ec2, subnet_id: str) -> dict[str, str]:
    """``{route table id: association id}`` of every explicit association naming the subnet."""
    found = {}
    pages = ec2.get_paginator("describe_route_tables").paginate(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
    )
    for page in pages:
        for table in page["RouteTables"]:
            for assoc in table["Associations"]:
                if assoc.get("SubnetId") == subnet_id and assoc["AssociationState"]["State"] == "associated":
                    found[table["RouteTableId"]] = assoc["RouteTableAssociationId"]
    return found


def _settle(ec2, subnet_id: str, want_tables: set[str], budget_s: float = 60.0) -> dict[str, str]:
    """Poll the subnet's explicit associations until they name exactly ``want_tables``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _explicit_tables(ec2, subnet_id)
        if set(found) == want_tables:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"subnet's explicit associations name {sorted(found)!r}, expected {sorted(want_tables)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating AssociateRouteTable for a subnet already on that same table succeeds with the
    existing association, adding none, and a second subnet joins the table with its own.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/create-vpc-route-table.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rtbagain-")

    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    subnets = []
    for block in (_SUBNET, _SECOND_SUBNET):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=block, TagSpecifications=_tagged("subnet", name)
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    first_subnet, second_subnet = subnets

    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=_tagged("route-table", name)
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))

    assoc_1 = ec2.associate_route_table(RouteTableId=table, SubnetId=first_subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc_1),
                             "InvalidAssociationID.NotFound"))
    assert assoc_1.startswith("rtbassoc-"), f"association id {assoc_1!r} is not an rtbassoc- id"
    held = _settle(ec2, first_subnet, {table})
    assert held == {table: assoc_1}, f"after the first association the subnet reads {held!r}"

    # The identical request again answers with the association the subnet already holds.
    again = ec2.associate_route_table(RouteTableId=table, SubnetId=first_subnet)
    got = (again["AssociationId"], again["AssociationState"]["State"])
    assert got == (assoc_1, "associated"), (
        f"repeating the association answered {got!r}, expected the existing association, associated"
    )
    held = _explicit_tables(ec2, first_subnet)
    assert held == {table: assoc_1}, f"after the repeat the subnet reads {held!r}"

    # Legal neighbour: another subnet joins the same table, and the table then lists both.
    assoc_2 = ec2.associate_route_table(RouteTableId=table, SubnetId=second_subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc_2),
                             "InvalidAssociationID.NotFound"))
    assert assoc_2.startswith("rtbassoc-") and assoc_2 != assoc_1, (
        f"the second subnet's association id {assoc_2!r} is not a new rtbassoc- id"
    )
    held = _settle(ec2, second_subnet, {table})
    assert held == {table: assoc_2}, f"the second subnet reads {held!r}"
    listed = {
        a["SubnetId"]: a["RouteTableAssociationId"]
        for a in ec2.describe_route_tables(RouteTableIds=[table])["RouteTables"][0]["Associations"]
    }
    assert listed == {first_subnet: assoc_1, second_subnet: assoc_2}, (
        f"the table lists associations {listed!r}, expected one per subnet"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
