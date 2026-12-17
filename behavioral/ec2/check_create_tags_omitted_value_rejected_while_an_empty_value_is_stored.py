"""create-tags-omitted-value-rejected-while-an-empty-value-is-stored."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-omitted-value-rejected-while-an-empty-value-is-stored"
GROUP = "tagging"
SERVICES = ["ec2"]

_TAG = [{"Key": "sim2real", "Value": "tag-empty-value"}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _values(ec2, resource_id: str, key: str) -> list:
    """Every value DescribeTags reports for ``key`` on the resource."""
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[
            {"Name": "resource-id", "Values": [resource_id]},
            {"Name": "key", "Values": [key]},
        ]
    )
    return [t["Value"] for page in pages for t in page["Tags"]]


def _settles_to(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; raise naming the last value when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.0)


def _vpcs_with_key(ec2, key: str) -> list:
    """VPC ids a tag-key filter for ``key`` returns."""
    pages = ec2.get_paginator("describe_vpcs").paginate(
        Filters=[{"Name": "tag-key", "Values": [key]}]
    )
    return sorted(v["VpcId"] for page in pages for v in page["Vpcs"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateTags refuses a tag whose Value member is left out and tags nothing, while a tag sent
    with an empty Value is stored as the empty string and replaces an existing value of its key.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    key = ctx.unique_name("sim2real-flag-")

    code, msg = _refusal(lambda: ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": key}]))
    assert (code, msg) == (
        "InvalidParameterValue",
        "Tag value cannot be null. Use empty string instead.",
    ), f"a tag sent without a Value member answered {(code, msg)!r}"
    assert _values(ec2, vpc_id, key) == [], (
        f"the refused tag must not be stored, DescribeTags reports {_values(ec2, vpc_id, key)!r}"
    )

    ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": key, "Value": ""}])
    _settles_to(lambda: _values(ec2, vpc_id, key), [""],
                "DescribeTags for the key sent with an empty value")
    _settles_to(lambda: _vpcs_with_key(ec2, key), [vpc_id],
                "a tag-key filter must find exactly the tagged VPC")

    ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": key, "Value": "set"}])
    _settles_to(lambda: _values(ec2, vpc_id, key), ["set"],
                "a non-empty value must replace the empty value")

    ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": key, "Value": ""}])
    _settles_to(lambda: _values(ec2, vpc_id, key), [""],
                "an empty value must replace the non-empty value")

    again_code, again_msg = _refusal(
        lambda: ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": key}])
    )
    assert (again_code, again_msg) == (
        "InvalidParameterValue",
        "Tag value cannot be null. Use empty string instead.",
    ), f"omitting the Value of an existing key answered {(again_code, again_msg)!r}"
    vpc_tags = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["Tags"]
    assert {"Key": key, "Value": ""} in vpc_tags, (
        f"the refused tag must leave the stored empty value in place, DescribeVpcs has {vpc_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
