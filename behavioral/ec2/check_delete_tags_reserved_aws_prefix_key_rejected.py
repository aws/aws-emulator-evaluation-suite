"""delete-tags-reserved-aws-prefix-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-reserved-aws-prefix-key-rejected"
GROUP = "tagging"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _keys(ec2, vpc_id: str) -> dict[str, str]:
    """The VPC's tags as DescribeTags lists them."""
    out: dict[str, str] = {}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
    )
    for page in pages:
        for t in page["Tags"]:
            out[t["Key"]] = t["Value"]
    return out


def _await(read, want, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    got = read()
    while got != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {want!r}, last read {got!r}")
        time.sleep(2)
        got = read()
    return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTags refuses a tag key starting with the reserved 'aws:' prefix and removes nothing,
    not even the user key listed beside it; the same request without that key succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dta-")
    user_key = "purpose"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[
            {
                "ResourceType": "vpc",
                "Tags": [
                    {"Key": "sim2real", "Value": label},
                    {"Key": user_key, "Value": "scratch"},
                ],
            }
        ],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    start = {"sim2real": label, user_key: "scratch"}
    _await(lambda: _keys(ec2, vpc_id), start, "tags after create")

    reserved = f"aws:{label}"
    code, message = _refusal(
        lambda: ec2.delete_tags(
            Resources=[vpc_id], Tags=[{"Key": user_key}, {"Key": reserved}]
        )
    )
    assert (code, message) == (
        "InvalidParameterValue",
        f"Value ( {reserved} ) for parameter key is invalid. "
        "Tag keys starting with 'aws:' are reserved for internal use",
    ), f"refusal of the reserved key was {(code, message)!r}"

    # The refused request is all-or-nothing: the user key listed beside it is still there.
    held = _keys(ec2, vpc_id)
    assert held == start, f"a refused DeleteTags changed the tags to {held!r}"

    ec2.delete_tags(Resources=[vpc_id], Tags=[{"Key": user_key}])
    _await(lambda: _keys(ec2, vpc_id), {"sim2real": label}, "after the legal DeleteTags")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
