"""ec2mr-pub-describe-route-tables-rejects-misspelled-association-filter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-pub-describe-route-tables-rejects-misspelled-association-filter"
GROUP = "public-subnet-route-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unknown DescribeRouteTables filter name is rejected outright, never answered with an
    empty result set — the correctly-spelled filter is also legitimately empty for a nonexistent
    subnet, so only the rejection tells the two apart. The control builds its own VPC.
    """
    ec2 = ctx.client("ec2")

    # Two misspellings that a real caller reaches for, both measured against real AWS. Each is a
    # separate assertion rather than a loop, so a failure names which spelling was accepted.
    error = _error(lambda: ec2.describe_route_tables(
        Filters=[{"Name": "association.subnetid", "Values": ["subnet-00000000000000000"]}]))
    got = (error.get("Code"), error.get("Message"))
    assert got == ("InvalidParameterValue", "The filter 'association.subnetid' is invalid"), (
        f"the filter 'association.subnetid' returned {got!r}, expected "
        f"('InvalidParameterValue', \"The filter 'association.subnetid' is invalid\") — an empty "
        f"RouteTables list here is indistinguishable from a correctly-spelled filter matching an "
        f"implicitly-associated subnet"
    )
    error = _error(lambda: ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet_id", "Values": ["subnet-00000000000000000"]}]))
    got = (error.get("Code"), error.get("Message"))
    assert got == ("InvalidParameterValue", "The filter 'association.subnet_id' is invalid"), (
        f"the filter 'association.subnet_id' (underscore) returned {got!r}, expected "
        f"('InvalidParameterValue', \"The filter 'association.subnet_id' is invalid\")"
    )

    # --- the positive control: the correctly-spelled filter is ACCEPTED ----------------------- #
    # Accepted and empty for a subnet id that does not exist, which is the contrast that makes the
    # rejections above meaningful: the service distinguishes "unknown filter" from "no match".
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id",
                  "Values": ["subnet-00000000000000000"]}])["RouteTables"]
    assert tables == [], (
        f"the correctly-spelled filter matched {[t['RouteTableId'] for t in tables]!r} for a "
        f"nonexistent subnet id, expected an empty list"
    )

    # And accepted with a real result: the check's own VPC holds one explicitly associated subnet
    # and one implicit one, so "accepted" is not merely "always empty".
    vpc = _control_vpc(ctx, ec2)
    scope = [{"Name": "vpc-id", "Values": [vpc]}]
    subnets = ec2.describe_subnets(Filters=scope)["Subnets"]
    assert len(subnets) == 2, (
        f"the control VPC {vpc!r} in {ctx.region!r} reports {len(subnets)} subnets, expected 2"
    )
    # ...and its result set agrees, subnet by subnet, with the associations read from the UNFILTERED
    # listing. One expected outcome, no branch on what the region happens to contain: the filter is a
    # projection of the same state, so the two views must agree exactly — including on the subnets
    # for which the correct answer is the empty list.
    all_tables = [t for page in ec2.get_paginator("describe_route_tables").paginate(Filters=scope)
                  for t in page["RouteTables"]]
    from_listing: dict[str, list[str]] = {s["SubnetId"]: [] for s in subnets}
    for t in all_tables:
        for a in t.get("Associations") or []:
            if a.get("SubnetId") in from_listing:
                from_listing[a["SubnetId"]].append(t["RouteTableId"])
    from_filter = {sid: sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [sid]}])["RouteTables"])
        for sid in from_listing}
    expected = {sid: sorted(v) for sid, v in from_listing.items()}
    assert any(expected.values()), (
        f"no subnet of {vpc!r} lists an explicit association in the listing: {expected!r}"
    )
    assert from_filter == expected, (
        f"the association.subnet-id filter disagrees with the unfiltered listing over "
        f"{len(expected)} subnets in {ctx.region!r}: filter said {from_filter!r}, the listing's own "
        f"Associations rows say {expected!r}"
    )


# ===== helpers =====
def _control_vpc(ctx, ec2) -> str:
    """A VPC with one subnet explicitly associated to a custom route table and one left implicit."""
    tags = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": ctx.unique_name("sim2real-ec2mr-pub-")}]}]
    vpc = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    for cidr in ("10.93.1.0/24", "10.93.2.0/24"):
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr,
                                   TagSpecifications=tags("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=subnet: _gone(lambda: ec2.delete_subnet(SubnetId=s),
                                              "InvalidSubnetID.NotFound"))
    rtb = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=tags("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_route_table(RouteTableId=rtb),
                                 "InvalidRouteTableID.NotFound"))
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                                 "InvalidAssociationID.NotFound"))
    return vpc


def _gone(fn, code: str) -> None:
    """Run a delete; only ``code``, the resource's own not-found answer, counts as already done."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _error(fn) -> dict:
    """The AWS error dict fn() raises; RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
