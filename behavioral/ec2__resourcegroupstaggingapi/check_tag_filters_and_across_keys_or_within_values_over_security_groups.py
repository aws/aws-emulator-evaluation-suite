"""tag-filters-and-across-keys-or-within-values-over-security-groups."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-filters-and-across-keys-or-within-values-over-security-groups"
GROUP = "tag-discovery"
SERVICES = ["ec2", "resourcegroupstaggingapi"]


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


def _matching_arns(rgt, filters) -> set:
    """Every security-group ARN GetResources returns for ``filters``, all pages read."""
    found = set()
    pages = rgt.get_paginator("get_resources").paginate(
        ResourceTypeFilters=["ec2:security-group"], TagFilters=filters
    )
    for page in pages:
        found.update(m["ResourceARN"] for m in page["ResourceTagMappingList"])
    return found


def _poll_until(read, want, ctx, what: str):
    """Read until ``read()`` equals ``want``; raise quoting the last answer at the deadline."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last answer {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2.0)


def _group_id_from_arn(arn: str) -> str:
    resource = arn.split(":", 5)[5]
    kind, _, group_id = resource.partition("/")
    assert kind == "security-group" and group_id.startswith("sg-"), (
        f"GetResources returned an ARN whose resource part is {resource!r}"
    )
    return group_id


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResources over EC2 security groups ANDs separate TagFilters and ORs the values of one
    filter, and a filter with no values matches any value of its key.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html
    """
    ec2 = ctx.client("ec2")
    rgt = ctx.client("resourcegroupstaggingapi")
    stem = ctx.unique_name("sim2real-xsvc-tf-")
    colour_key = f"{stem}-colour"
    tier_key = f"{stem}-tier"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": stem}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    def _group(suffix: str, extra: list) -> str:
        gid = ec2.create_security_group(
            GroupName=f"{stem}-{suffix}", Description="sim2real tag filter subject", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}, *extra]}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        return gid

    red = _group("red", [{"Key": colour_key, "Value": "red"}, {"Key": tier_key, "Value": "edge"}])
    blue = _group("blue", [{"Key": colour_key, "Value": "blue"}])

    # The ARNs are the ones the tagging index publishes; the poll waits until it lists both.
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        both = _matching_arns(rgt, [{"Key": colour_key, "Values": ["red", "blue"]}])
        if len(both) == 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"two values of one key should match both groups; GetResources gave {sorted(both)!r}"
            )
        time.sleep(2.0)

    ids = {_group_id_from_arn(arn): arn for arn in both}
    assert set(ids) == {red, blue}, (
        f"the two-value filter matched groups {sorted(ids)!r}, expected the red and blue groups"
    )
    red_arn, blue_arn = ids[red], ids[blue]

    one_value = _poll_until(
        lambda: _matching_arns(rgt, [{"Key": colour_key, "Values": ["blue"]}]),
        {blue_arn}, ctx, "a single value of the key",
    )
    assert one_value == {blue_arn}, f"colour=blue matched {sorted(one_value)!r}"

    anded = _poll_until(
        lambda: _matching_arns(rgt, [{"Key": colour_key, "Values": ["red", "blue"]},
                                     {"Key": tier_key, "Values": ["edge"]}]),
        {red_arn}, ctx, "two filters must both hold",
    )
    assert anded == {red_arn}, f"colour in (red, blue) AND tier=edge matched {sorted(anded)!r}"

    key_only = _poll_until(
        lambda: _matching_arns(rgt, [{"Key": tier_key}]),
        {red_arn}, ctx, "a key with no values matches any value",
    )
    assert key_only == {red_arn}, f"the valueless tier filter matched {sorted(key_only)!r}"

    contradictory = _poll_until(
        lambda: _matching_arns(rgt, [{"Key": colour_key, "Values": ["blue"]},
                                     {"Key": tier_key, "Values": ["edge"]}]),
        set(), ctx, "no group carries colour=blue AND tier=edge",
    )
    assert contradictory == set(), f"colour=blue AND tier=edge matched {sorted(contradictory)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
