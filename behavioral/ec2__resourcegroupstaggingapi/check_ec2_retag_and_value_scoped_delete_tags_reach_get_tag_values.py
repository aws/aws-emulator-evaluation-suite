"""ec2-retag-and-value-scoped-delete-tags-reach-get-tag-values."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-retag-and-value-scoped-delete-tags-reach-get-tag-values"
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


def _converge(read, done, ctx, what: str):
    """Read until ``done(answer)`` holds; raise quoting the last answer at the deadline."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last answer {got!r}")
        time.sleep(2.0)


def _tag_values(rgt, key: str) -> list:
    values = []
    for page in rgt.get_paginator("get_tag_values").paginate(Key=key):
        values.extend(page["TagValues"])
    return sorted(values)


def _arn_tags(rgt, arn: str) -> dict:
    """The tags GetResources reports for ``arn``, or None when it does not list the ARN."""
    mappings = rgt.get_resources(ResourceARNList=[arn])["ResourceTagMappingList"]
    for m in mappings:
        if m["ResourceARN"] == arn:
            return {t["Key"]: t["Value"] for t in m["Tags"]}
    return None


def _native_value(ec2, group_id: str, key: str):
    found = ec2.describe_tags(Filters=[
        {"Name": "resource-id", "Values": [group_id]}, {"Name": "key", "Values": [key]}])["Tags"]
    return [t["Value"] for t in found]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EC2 tag overwrite replaces the value GetTagValues and GetResources report, a DeleteTags
    naming a stale value leaves the tag, and one naming the current value removes it from both.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    rgt = ctx.client("resourcegroupstaggingapi")
    stem = ctx.unique_name("sim2real-xsvc-rt-")
    key = f"{stem}-stage"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": stem}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=stem, Description="sim2real retag subject", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": key, "Value": "draft"}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))

    listed = _converge(
        lambda: [m["ResourceARN"] for page in rgt.get_paginator("get_resources").paginate(
            ResourceTypeFilters=["ec2:security-group"],
            TagFilters=[{"Key": key, "Values": ["draft"]}]) for m in page["ResourceTagMappingList"]],
        lambda arns: len(arns) == 1, ctx, "GetResources never listed the tagged group",
    )
    arn = listed[0]
    assert arn.endswith(f":security-group/{group_id}"), (
        f"GetResources listed {arn!r} for the tag set on group {group_id!r}"
    )

    first = _converge(lambda: _tag_values(rgt, key), lambda v: v == ["draft"], ctx,
                      "GetTagValues never reported the creation-time value")
    assert first == ["draft"], f"GetTagValues gave {first!r} for the creation-time tag"

    ec2.create_tags(Resources=[group_id], Tags=[{"Key": key, "Value": "final"}])
    replaced = _converge(lambda: _tag_values(rgt, key), lambda v: v == ["final"], ctx,
                         "GetTagValues never replaced the overwritten value")
    assert replaced == ["final"], f"after the EC2 overwrite GetTagValues gave {replaced!r}"
    mapped = _converge(lambda: _arn_tags(rgt, arn), lambda t: t is not None and t.get(key) == "final",
                       ctx, "GetResources never reported the overwritten value")
    assert mapped == {"sim2real": CHECK, key: "final"}, f"GetResources tags were {mapped!r}"

    # DeleteTags with a Value removes the tag only when the value matches.
    ec2.delete_tags(Resources=[group_id], Tags=[{"Key": key, "Value": "draft"}])
    kept = _converge(lambda: _native_value(ec2, group_id, key), lambda v: v != [], ctx,
                     "DescribeTags lost the tag after a stale-value delete")
    assert kept == ["final"], f"a DeleteTags naming the stale value left {kept!r}"
    still = _tag_values(rgt, key)
    assert still == ["final"], f"after the stale-value delete GetTagValues gave {still!r}"

    ec2.delete_tags(Resources=[group_id], Tags=[{"Key": key, "Value": "final"}])
    gone = _converge(lambda: _tag_values(rgt, key), lambda v: v == [], ctx,
                     "GetTagValues kept the value after the matching delete")
    assert gone == [], f"after the matching delete GetTagValues gave {gone!r}"
    remaining = _converge(lambda: _arn_tags(rgt, arn), lambda t: t is not None and key not in t,
                          ctx, "GetResources kept the deleted key")
    assert remaining == {"sim2real": CHECK}, f"after the delete GetResources tags were {remaining!r}"
    native = _converge(lambda: _native_value(ec2, group_id, key), lambda v: v == [], ctx,
                       "DescribeTags kept the deleted key")
    assert native == [], f"DescribeTags still reports {native!r} for the deleted key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
