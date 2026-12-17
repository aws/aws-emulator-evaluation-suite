"""tag-resources-aws-prefixed-key-on-security-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-aws-prefixed-key-on-security-group-rejected"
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
    found = ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [group_id]}])["Tags"]
    return {t["Key"] for t in found}


def _outcome(fn):
    """What a TagResources call answered: the raised error, or its FailedResourcesMap."""
    try:
        return ("returned", fn().get("FailedResourcesMap", {}))
    except ClientError as exc:
        return ("raised", exc.response["Error"]["Code"], exc.response["Error"]["Message"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources refuses a key under the reserved aws: prefix on an EC2 security group and
    stores nothing, while the same call with a key that only starts with "aws" tags the group.
    """
    ec2 = ctx.client("ec2")
    rgt = ctx.client("resourcegroupstaggingapi")
    stem = ctx.unique_name("sim2real-xsvc-ap-")
    marker = f"{stem}-find"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": stem}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=stem, Description="sim2real reserved prefix subject", VpcId=vpc_id,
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

    reserved_key = f"aws:{stem}"
    refused = _outcome(lambda: rgt.tag_resources(ResourceARNList=[arn],
                                                 Tags={reserved_key: "reserved"}))
    assert refused == (
        "raised", "InvalidParameterException", "The caller isn't allowed to modify system tags."
    ), f"TagResources with an aws: prefixed key answered {refused!r}"

    # The legal neighbour: "aws" with no colon is an ordinary user key.
    neighbour_key = f"aws{stem}"
    control = _outcome(lambda: rgt.tag_resources(ResourceARNList=[arn],
                                                 Tags={neighbour_key: "reserved"}))
    assert control == ("returned", {}), f"TagResources with key 'aws<name>' answered {control!r}"

    keys = _converge(lambda: _native_keys(ec2, group_id), lambda k: neighbour_key in k, ctx,
                     "DescribeTags never showed the neighbour key")
    assert keys == {"sim2real", marker, neighbour_key}, (
        f"after the refused and the accepted call the group's EC2 tag keys were {sorted(keys)!r}"
    )
    assert reserved_key not in keys, f"the refused aws: key reached EC2: {sorted(keys)!r}"

    mapped = _converge(
        lambda: [{t["Key"] for t in m["Tags"]}
                 for m in rgt.get_resources(ResourceARNList=[arn])["ResourceTagMappingList"]],
        lambda found: len(found) == 1 and neighbour_key in found[0], ctx,
        "GetResources never reported the neighbour key",
    )
    assert mapped == [{"sim2real", marker, neighbour_key}], (
        f"GetResources reported tag keys {mapped!r} for the group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
