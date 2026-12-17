"""describe-tags-resource-type-filter-returns-only-tags-of-that-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-resource-type-filter-returns-only-tags-of-that-type"
GROUP = "tagging"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _typed(ec2, key: str, types: list | None) -> dict:
    """{resource id: resource type} of the rows carrying ``key``, narrowed to ``types`` if given."""
    filters = [{"Name": "key", "Values": [key]}]
    if types is not None:
        filters.append({"Name": "resource-type", "Values": types})
    out = {}
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        for r in page["Tags"]:
            out[r["ResourceId"]] = r["ResourceType"]
    return out


def _until(read, want: dict, *, budget_s: float = 60.0) -> dict:
    """Read until ``read()`` equals ``want``; tags written at create may list late."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s DescribeTags gave {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DescribeTags resource-type filter keeps only the tags of resources of the listed types,
    so one key shared by a VPC, a subnet and a security group splits cleanly by type.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeTags.html
    """
    ec2 = ctx.client("ec2")
    key = ctx.unique_name("sim2real-rty-")

    def spec(rtype: str) -> list:
        return [{"ResourceType": rtype, "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": key, "Value": rtype}]}]

    vpc = ec2.create_vpc(CidrBlock="10.67.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"the VPC id has an unexpected shape ({len(vpc)} chars)"

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rty-sg-"), Description="sim2real resource type filter",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), f"the security group id has an unexpected shape ({len(sg)} chars)"

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.67.1.0/24", TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), f"the subnet id has an unexpected shape ({len(subnet)} chars)"

    every = {vpc: "vpc", sg: "security-group", subnet: "subnet"}
    _until(lambda: _typed(ec2, key, None), every)

    for rtype, rid in (("vpc", vpc), ("security-group", sg), ("subnet", subnet)):
        only = _typed(ec2, key, [rtype])
        assert only == {rid: rtype}, f"resource-type={rtype!r} selected {only!r}, expected {rid!r} alone"

    two = _typed(ec2, key, ["vpc", "subnet"])
    assert two == {vpc: "vpc", subnet: "subnet"}, (
        f"resource-type vpc+subnet selected {two!r}, expected the VPC and subnet and no security group"
    )

    none = _typed(ec2, key, ["instance"])
    assert none == {}, f"resource-type=instance selected {none!r} though no instance carries the key"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
