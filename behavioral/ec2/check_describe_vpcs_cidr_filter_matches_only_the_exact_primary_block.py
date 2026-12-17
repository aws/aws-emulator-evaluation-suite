"""describe-vpcs-cidr-filter-matches-only-the-exact-primary-block."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-vpcs-cidr-filter-matches-only-the-exact-primary-block"
GROUP = "vpc-filters"
SERVICES = ["ec2"]

_PRIMARY = "10.64.0.0/16"
_SECONDARY = "10.65.0.0/16"


def _tag_spec(resource_type: str, name: str) -> list:
    return [{
        "ResourceType": resource_type,
        "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
    }]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _matching(ec2, vpc_id: str, name: str, value: str) -> list:
    """Ids DescribeVpcs returns for filter ``name`` = ``value``, scoped to the check's VPC."""
    pages = ec2.get_paginator("describe_vpcs").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": name, "Values": [value]}]
    )
    return [v["VpcId"] for page in pages for v in page["Vpcs"]]


def _until(read, want, budget_s: float, what: str):
    """Call ``read`` until it returns ``want``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: stayed {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The DescribeVpcs cidr filter matches a VPC only by its exact primary IPv4 block: not a
    secondary block, not a narrower prefix, and not the address without its prefix length.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVpcs.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-vpccidr")
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 60))

    vpc_id = ec2.create_vpc(
        CidrBlock=_PRIMARY, TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    association = ec2.associate_vpc_cidr_block(VpcId=vpc_id, CidrBlock=_SECONDARY)
    assoc_id = association["CidrBlockAssociation"]["AssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_vpc_cidr_block(AssociationId=assoc_id),
        "InvalidVpcCidrBlockAssociationIdError.NotFound",
    ))

    def _secondary_state():
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        states = {
            a["CidrBlock"]: a["CidrBlockState"]["State"]
            for a in vpc.get("CidrBlockAssociationSet", [])
        }
        return states.get(_SECONDARY)

    _until(_secondary_state, "associated", budget, "the secondary block's association state")

    _until(lambda: _matching(ec2, vpc_id, "cidr", _PRIMARY), [vpc_id], budget,
           "the cidr filter on the primary block")
    _until(lambda: _matching(ec2, vpc_id, "cidr-block-association.cidr-block", _SECONDARY),
           [vpc_id], budget, "the cidr-block-association filter on the secondary block")

    by_secondary = _matching(ec2, vpc_id, "cidr", _SECONDARY)
    assert by_secondary == [], (
        f"the cidr filter matched the VPC by its secondary block: {len(by_secondary)} result(s)"
    )
    narrower = _PRIMARY.replace("/16", "/17")
    by_narrower = _matching(ec2, vpc_id, "cidr", narrower)
    assert by_narrower == [], (
        f"the cidr filter matched {narrower!r} against a {_PRIMARY!r} VPC: "
        f"{len(by_narrower)} result(s)"
    )

    bare = _PRIMARY.split("/")[0]
    by_bare = _matching(ec2, vpc_id, "cidr", bare)
    assert by_bare == [], (
        f"a cidr filter value without a prefix length matched {len(by_bare)} VPC(s)"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
