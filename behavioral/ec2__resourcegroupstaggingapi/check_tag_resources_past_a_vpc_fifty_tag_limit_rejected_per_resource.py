"""tag-resources-past-a-vpc-fifty-tag-limit-rejected-per-resource."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-past-a-vpc-fifty-tag-limit-rejected-per-resource"
GROUP = "tag-limit"
SERVICES = ["ec2", "resourcegroupstaggingapi"]

_EC2_TAG_LIMIT = 50
_TAG_WAIT_S = 60.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc_tag_set(ctx, label: str, extra_tags: int) -> dict:
    """The tags a VPC is created with: its name, the run marker and numbered filler tags."""
    tag_set = {"Name": ctx.unique_name(f"sim2real-xsvc-{label}-"), "sim2real": CHECK}
    tag_set.update({f"filler-{i:02d}": f"v{i}" for i in range(extra_tags)})
    return tag_set


def _new_vpc(ctx, ec2, cidr: str, tag_set: dict) -> str:
    """A VPC carrying ``tag_set`` from its create call, with its delete registered."""
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[
            {"ResourceType": "vpc", "Tags": [{"Key": k, "Value": v} for k, v in tag_set.items()]}
        ],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned an id of shape {vpc_id[:4]!r}"
    return vpc_id


def _ec2_tags(ec2, vpc_id: str) -> dict:
    """The VPC's tags as EC2's own DescribeTags reports them."""
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
    )
    return {t["Key"]: t["Value"] for page in pages for t in page["Tags"]}


def _tags_when(ctx, ec2, vpc_id: str, settled, what: str) -> dict:
    """DescribeTags read until ``settled(tags)`` holds; EC2 tag reads converge, so it is bounded."""
    left = ctx.time_left()
    cap = _TAG_WAIT_S if left is None else max(5.0, min(_TAG_WAIT_S, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        seen = _ec2_tags(ec2, vpc_id)
        if settled(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"DescribeTags never showed {what} within {cap:.0f} s; last read held "
                f"{len(seen)} tags"
            )
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """TagResources over a VPC already at EC2's 50-tag limit and one with room reports only the
    full VPC in FailedResourcesMap with EC2's own TagLimitExceeded, leaves its tags unchanged, and
    tags it once one of its tags is removed.
    """
    ec2 = ctx.client("ec2")
    rgt = ctx.client("resourcegroupstaggingapi")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    full_set = _vpc_tag_set(ctx, "full", _EC2_TAG_LIMIT - 2)
    roomy_set = _vpc_tag_set(ctx, "roomy", 0)
    full = _new_vpc(ctx, ec2, "10.81.0.0/16", full_set)
    roomy = _new_vpc(ctx, ec2, "10.82.0.0/16", roomy_set)
    before = _tags_when(
        ctx, ec2, full, lambda t: t == full_set, f"the full VPC's {_EC2_TAG_LIMIT} create-time tags"
    )
    _tags_when(ctx, ec2, roomy, lambda t: t == roomy_set, "the roomy VPC's create-time tags")

    arn = {v: f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/{v}" for v in (full, roomy)}
    added = {"limit-probe": "one-more"}
    result = rgt.tag_resources(ResourceARNList=[arn[full], arn[roomy]], Tags=added)
    failed = result.get("FailedResourcesMap", {})
    assert sorted(failed) == [arn[full]], (
        f"FailedResourcesMap named {len(failed)} resource(s), full VPC among them: "
        f"{arn[full] in failed}, roomy VPC among them: {arn[roomy] in failed}"
    )
    detail = failed[arn[full]]
    assert detail.get("ErrorCode") == "TagLimitExceeded", (
        f"the per-resource ErrorCode was {detail.get('ErrorCode')!r}, expected TagLimitExceeded"
    )
    assert detail.get("StatusCode") == 400, (
        f"the per-resource StatusCode was {detail.get('StatusCode')!r}, expected 400"
    )
    expected_message = (
        f"The resultant tag set must not have more than {_EC2_TAG_LIMIT} user tags."
    )
    assert detail.get("ErrorMessage") == expected_message, (
        f"the per-resource ErrorMessage was {detail.get('ErrorMessage')!r}, "
        f"expected {expected_message!r}"
    )

    # The same request's write to the roomy VPC is visible before the refused VPC is read, so a
    # write the refusal should have prevented has had the same time to show.
    _tags_when(
        ctx, ec2, roomy, lambda t: t == {**roomy_set, **added}, "limit-probe on the roomy VPC"
    )
    after = _ec2_tags(ec2, full)
    assert after == before, (
        f"the refused VPC's tags changed: added {sorted(set(after) - set(before))!r}, "
        f"removed {sorted(set(before) - set(after))!r}"
    )

    ec2.delete_tags(Resources=[full], Tags=[{"Key": "filler-00"}])
    trimmed = {k: v for k, v in before.items() if k != "filler-00"}
    _tags_when(ctx, ec2, full, lambda t: t == trimmed, "filler-00 removed from the full VPC")
    retry = rgt.tag_resources(ResourceARNList=[arn[full]], Tags=added)
    assert retry.get("FailedResourcesMap", {}) == {}, (
        f"with one tag removed the VPC was still refused: {retry.get('FailedResourcesMap')!r}"
    )
    final = _tags_when(
        ctx,
        ec2,
        full,
        lambda t: t == {**trimmed, **added},
        f"limit-probe added beside {_EC2_TAG_LIMIT - 1} remaining tags",
    )
    assert len(final) == _EC2_TAG_LIMIT, (
        f"after the retry the VPC holds {len(final)} tags, expected {_EC2_TAG_LIMIT}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
