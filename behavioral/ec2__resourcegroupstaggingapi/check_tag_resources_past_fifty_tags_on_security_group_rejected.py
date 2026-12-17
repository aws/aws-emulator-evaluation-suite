"""tag-resources-past-fifty-tags-on-security-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-past-fifty-tags-on-security-group-rejected"
GROUP = "tag-validation"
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


def _native_keys(ec2, group_id: str) -> set:
    keys = set()
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [group_id]}])
    for page in pages:
        keys.update(t["Key"] for t in page["Tags"])
    return keys


def _outcome(fn):
    """What a TagResources call answered: the raised error, or its FailedResourcesMap."""
    try:
        return ("returned", fn().get("FailedResourcesMap", {}))
    except ClientError as exc:
        return ("raised", exc.response["Error"]["Code"], exc.response["Error"]["Message"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources fills an EC2 security group until its per-resource tag limit refuses one tag
    more, stores nothing of a refused batch, and takes the same tag once a slot is freed.
    """
    ec2 = ctx.client("ec2")
    rgt = ctx.client("resourcegroupstaggingapi")
    stem = ctx.unique_name("sim2real-xsvc-tl-")
    marker = f"{stem}-find"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": stem}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=stem, Description="sim2real tag limit subject", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": marker, "Value": "yes"}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))

    listed = _converge(
        lambda: [m["ResourceARN"] for page in rgt.get_paginator("get_resources").paginate(
            ResourceTypeFilters=["ec2:security-group"],
            TagFilters=[{"Key": marker}]) for m in page["ResourceTagMappingList"]],
        lambda arns: len(arns) == 1, ctx, "GetResources never listed the tagged group",
    )
    arn = listed[0]

    assert arn.endswith(f":security-group/{group_id}"), (
        f"GetResources listed {arn!r} for the tag set on group {group_id!r}"
    )

    # Grow the tag set in batches, halving the batch after each refusal, until one tag more is
    # refused: the count held then is the limit, found rather than assumed.
    held = {"sim2real", marker}
    refused_keys = set()
    refusals = []
    step, sent, calls = 32, 0, 0
    while step >= 1:
        calls += 1
        assert calls <= 20, f"the group still took tags after {calls - 1} batches"
        batch = {f"{stem}-f{sent + i:03d}": str(sent + i) for i in range(step)}
        sent += step
        got = _outcome(lambda: rgt.tag_resources(ResourceARNList=[arn], Tags=batch))
        assert got[0] == "returned", f"a tag batch of {step} raised: {got!r}"
        if got[1] == {}:
            held.update(batch)
            continue
        assert set(got[1]) == {arn}, f"FailedResourcesMap was keyed by {sorted(got[1])!r}"
        refusals.append(got[1][arn])
        refused_keys.update(batch)
        step //= 2
    limit = len(held)
    assert limit > 2, f"no tag beyond the two set at creation was accepted ({limit} held)"

    full = _converge(lambda: _native_keys(ec2, group_id), lambda k: k == held, ctx,
                     "DescribeTags never showed exactly the accepted tags")
    assert not full & refused_keys, f"a refused batch was stored: {sorted(full & refused_keys)!r}"

    expected_refusal = {
        "StatusCode": 400,
        "ErrorCode": "TagLimitExceeded",
        "ErrorMessage": f"The resultant tag set must not have more than {limit} user tags.",
    }
    assert refusals and all(r == expected_refusal for r in refusals), (
        f"with {limit} tags held the refusals were {refusals!r}"
    )

    extra_key = f"{stem}-extra"
    over = _outcome(lambda: rgt.tag_resources(ResourceARNList=[arn], Tags={extra_key: "x"}))
    assert over == ("returned", {arn: expected_refusal}), (
        f"one tag past the limit answered {over!r}"
    )

    freed = f"{stem}-f000"
    untag = rgt.untag_resources(ResourceARNList=[arn], TagKeys=[freed])
    assert untag.get("FailedResourcesMap", {}) == {}, f"UntagResources failed: {untag!r}"
    expected_freed = held - {freed}
    after_untag = _converge(lambda: _native_keys(ec2, group_id),
                            lambda k: k == expected_freed, ctx,
                            "DescribeTags never dropped the untagged key")
    assert extra_key not in after_untag, (
        f"the refused tag was stored: {sorted(after_untag)!r}"
    )

    retry = _outcome(lambda: rgt.tag_resources(ResourceARNList=[arn], Tags={extra_key: "x"}))
    assert retry == ("returned", {}), f"the same tag with a slot free answered {retry!r}"
    final = _converge(lambda: _native_keys(ec2, group_id), lambda k: extra_key in k, ctx,
                      "DescribeTags never showed the retried tag")
    assert final == expected_freed | {extra_key}, (
        f"after the retry the group's tag keys were {sorted(final)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
