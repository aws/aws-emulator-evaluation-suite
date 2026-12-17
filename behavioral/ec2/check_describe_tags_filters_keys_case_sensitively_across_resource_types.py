"""describe-tags-filters-keys-case-sensitively-across-resource-types."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-filters-keys-case-sensitively-across-resource-types"
GROUP = "tagging"
SERVICES = ["ec2"]

_FIELDS = {"ResourceId", "ResourceType", "Key", "Value"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rows(ec2, filters: list) -> list:
    """Every DescribeTags entry for ``filters``, across pages, as returned."""
    out = []
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        out.extend(page["Tags"])
    return out


def _settled(ec2, filters: list, want: set, *, budget_s: float = 60.0) -> list:
    """Poll DescribeTags until its (id, type, key, value) set equals ``want``; raise otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _rows(ec2, filters)
        got = {(r["ResourceId"], r["ResourceType"], r["Key"], r["Value"]) for r in rows}
        if got == want and len(rows) == len(want):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DescribeTags {[f['Name'] for f in filters]!r} gave "
                f"{sorted((t, k, v) for _, t, k, v in got)!r}, expected "
                f"{sorted((t, k, v) for _, t, k, v in want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTags answers ResourceId, ResourceType, Key and Value for tags on a VPC, a subnet and a
    security group; its key filter tells keys apart by case, a value filter of "" finds a tag with
    an empty value, and a resource-type filter keeps only that type's tags.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-dtags-")
    marker = {"Key": "sim2real", "Value": name}

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[
            {
                "ResourceType": "vpc",
                "Tags": [
                    marker,
                    {"Key": "Tier", "Value": "blue"},
                    {"Key": "tier", "Value": "green"},
                    {"Key": "Owner", "Value": ""},
                ],
            }
        ],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r}"

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.63.1.0/24",
        TagSpecifications=[
            {"ResourceType": "subnet", "Tags": [marker, {"Key": "tier", "Value": "green"}]}
        ],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real tag listing",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [marker, {"Key": "Tier", "Value": "blue"}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"security group id {sg_id!r}"

    mine = {"Name": "resource-id", "Values": [vpc_id, subnet_id, sg_id]}

    every = _settled(
        ec2,
        [mine],
        {
            (vpc_id, "vpc", "sim2real", name),
            (vpc_id, "vpc", "Tier", "blue"),
            (vpc_id, "vpc", "tier", "green"),
            (vpc_id, "vpc", "Owner", ""),
            (subnet_id, "subnet", "sim2real", name),
            (subnet_id, "subnet", "tier", "green"),
            (sg_id, "security-group", "sim2real", name),
            (sg_id, "security-group", "Tier", "blue"),
        },
    )
    shapes = {frozenset(r) for r in every}
    assert shapes == {frozenset(_FIELDS)}, (
        f"DescribeTags entries carry field sets {sorted(sorted(s) for s in shapes)!r}"
    )

    _settled(
        ec2,
        [mine, {"Name": "key", "Values": ["Tier"]}],
        {(vpc_id, "vpc", "Tier", "blue"), (sg_id, "security-group", "Tier", "blue")},
    )
    _settled(
        ec2,
        [mine, {"Name": "key", "Values": ["tier"]}],
        {(vpc_id, "vpc", "tier", "green"), (subnet_id, "subnet", "tier", "green")},
    )
    _settled(
        ec2,
        [mine, {"Name": "key", "Values": ["Owner"]}, {"Name": "value", "Values": [""]}],
        {(vpc_id, "vpc", "Owner", "")},
    )
    _settled(
        ec2,
        [mine, {"Name": "resource-type", "Values": ["security-group"]}],
        {(sg_id, "security-group", "sim2real", name), (sg_id, "security-group", "Tier", "blue")},
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
