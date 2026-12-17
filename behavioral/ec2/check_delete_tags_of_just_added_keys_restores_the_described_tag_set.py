"""delete-tags-of-just-added-keys-restores-the-described-tag-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-of-just-added-keys-restores-the-described-tag-set"
GROUP = "tagging"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _described(ec2, resource_id: str) -> set[tuple[str, str, str]]:
    """Every (resource type, key, value) DescribeTags lists for one resource, across all pages."""
    found: set[tuple[str, str, str]] = set()
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}]
    )
    for page in pages:
        for t in page["Tags"]:
            assert t["ResourceId"] == resource_id, "a resource-id filter returned another resource's tag"
            found.add((t["ResourceType"], t["Key"], t["Value"]))
    return found


def _settle(ec2, resource_id: str, want: set, budget_s: float) -> set:
    """Poll DescribeTags until it lists exactly ``want``; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _described(ec2, resource_id)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeTags listed {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting exactly the tag keys just added to a VPC (one by key and value, one by key alone)
    returns DescribeTags and DescribeVpcs to the tag set the VPC had before, keys and values intact.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tagrestore-")

    vpc = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name},
                     {"Key": "Tier", "Value": "blue"}],
        }],
    )["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id shape: {vpc_id!r}"

    before = {("vpc", "sim2real", name), ("vpc", "Name", name), ("vpc", "Tier", "blue")}
    _settle(ec2, vpc_id, before, 60)

    added = [{"Key": "Owner", "Value": "team-a"}, {"Key": "tier", "Value": "green"}]
    ec2.create_tags(Resources=[vpc_id], Tags=added)
    during = before | {("vpc", "Owner", "team-a"), ("vpc", "tier", "green")}
    _settle(ec2, vpc_id, during, 60)

    ec2.delete_tags(Resources=[vpc_id], Tags=[{"Key": "Owner", "Value": "team-a"}, {"Key": "tier"}])
    after = _settle(ec2, vpc_id, before, 60)
    assert ("vpc", "Tier", "blue") in after, (
        f"deleting key 'tier' removed the differently cased key 'Tier': {sorted(after)!r}"
    )

    deadline = time.monotonic() + 60
    while True:
        on_vpc = {
            (t["Key"], t["Value"])
            for t in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Tags", [])
        }
        if on_vpc == {(k, v) for _, k, v in before}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeVpcs lists tags {sorted(on_vpc)!r} after the delete")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
