"""describe-tags-resource-id-filter-returns-only-the-named-resources-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-resource-id-filter-returns-only-the-named-resources-tags"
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


def _select(ec2, filters: list) -> set:
    """Every (resource id, resource type, key, value) row DescribeTags returns for ``filters``."""
    rows = set()
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        for r in page["Tags"]:
            rows.add((r["ResourceId"], r["ResourceType"], r["Key"], r["Value"]))
    return rows


def _converge(read, want: set, *, budget_s: float = 60.0) -> set:
    """Read until ``read()`` equals ``want``; tags written at create may list late."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s DescribeTags gave {sorted(got)!r}, expected {sorted(want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DescribeTags resource-id filter returns every tag of the named resources and no tag of
    any other resource, even one sharing the same key and value.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeTags.html
    """
    ec2 = ctx.client("ec2")
    shared = ctx.unique_name("sim2real-rid-")

    def spec(rtype: str, own: str) -> list:
        return [{"ResourceType": rtype, "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": shared, "Value": "same"},
            {"Key": "only", "Value": own}]}]

    vpc = ec2.create_vpc(CidrBlock="10.66.0.0/16", TagSpecifications=spec("vpc", "network"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"the VPC id has an unexpected shape ({len(vpc)} chars)"

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rid-sg-"), Description="sim2real resource id filter",
        VpcId=vpc, TagSpecifications=spec("security-group", "firewall"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), f"the security group id has an unexpected shape ({len(sg)} chars)"

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.66.1.0/24", TagSpecifications=spec("subnet", "segment"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), f"the subnet id has an unexpected shape ({len(subnet)} chars)"

    def rows_of(rid: str, rtype: str, own: str) -> set:
        return {(rid, rtype, "sim2real", CHECK), (rid, rtype, shared, "same"), (rid, rtype, "only", own)}

    sg_rows = rows_of(sg, "security-group", "firewall")
    _converge(lambda: _select(ec2, [{"Name": "resource-id", "Values": [sg]}]), sg_rows)

    vpc_rows = rows_of(vpc, "vpc", "network")
    pair = _converge(lambda: _select(ec2, [{"Name": "resource-id", "Values": [vpc, sg]}]),
                     vpc_rows | sg_rows)
    strays = {r[0] for r in pair} - {vpc, sg}
    assert not strays, f"a two-id filter also returned rows of {len(strays)} other resource(s)"

    want_shared = {(vpc, "vpc", shared, "same"), (sg, "security-group", shared, "same"),
                   (subnet, "subnet", shared, "same")}
    _converge(lambda: _select(ec2, [{"Name": "key", "Values": [shared]}]), want_shared)

    narrowed = _select(ec2, [{"Name": "resource-id", "Values": [subnet]},
                             {"Name": "key", "Values": [shared]}])
    assert narrowed == {(subnet, "subnet", shared, "same")}, (
        f"resource-id and key together selected {sorted(narrowed)!r}, expected the subnet's one row"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
