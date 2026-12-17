"""delete-tags-with-a-value-removes-only-the-tags-whose-current-value-matches."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-with-a-value-removes-only-the-tags-whose-current-value-matches"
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


def _key_values(ec2, resources: list, key: str) -> dict:
    """{resource id: value} of ``key`` on each of ``resources`` that still carries it."""
    filters = [{"Name": "resource-id", "Values": resources}, {"Name": "key", "Values": [key]}]
    out = {}
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        for row in page["Tags"]:
            out[row["ResourceId"]] = row["Value"]
    return out


def _settle(read, want, *, budget_s: float = 60.0):
    """Read until ``read()`` equals ``want``; DescribeTags may reflect a write late."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s the tag read gave {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags given a key and a value removes the tag only from resources whose current value
    equals it, and an empty-string value removes only the tags whose value is empty.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    key = ctx.unique_name("sim2real-dtv-")
    marker = ctx.unique_name("sim2real-dtv-mark-")

    vpc = ec2.create_vpc(
        CidrBlock="10.65.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"the VPC id has an unexpected shape ({len(vpc)} chars)"

    holders = {}
    for colour in ("blue", "green", ""):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name("sim2real-dtv-sg-"),
            Description="sim2real value scoped tag deletion",
            VpcId=vpc,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": [
                {"Key": "sim2real", "Value": CHECK}, {"Key": key, "Value": colour},
                {"Key": marker, "Value": "on"}]}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        assert re.fullmatch(r"sg-[0-9a-f]+", gid), f"the security group id has an unexpected shape ({len(gid)} chars)"
        holders[colour] = gid
    every = list(holders.values())

    def read():
        return _key_values(ec2, every, key)

    _settle(read, {holders["blue"]: "blue", holders["green"]: "green", holders[""]: ""})

    ec2.delete_tags(Resources=every, Tags=[{"Key": key, "Value": "blue"}])
    _settle(read, {holders["green"]: "green", holders[""]: ""})

    _settle(lambda: _key_values(ec2, every, marker), {g: "on" for g in every})
    # The matching marker in the same request shows when this delete has taken effect.
    ec2.delete_tags(Resources=every,
                    Tags=[{"Key": key, "Value": "red"}, {"Key": marker, "Value": "on"}])
    _settle(lambda: _key_values(ec2, every, marker), {})
    after_mismatch = read()
    assert after_mismatch == {holders["green"]: "green", holders[""]: ""}, (
        f"after a delete naming a value no resource holds the key reads {after_mismatch!r}, "
        "expected the green and empty-value tags unchanged"
    )

    ec2.delete_tags(Resources=every, Tags=[{"Key": key, "Value": ""}])
    _settle(read, {holders["green"]: "green"})

    groups = ec2.describe_security_groups(GroupIds=every)["SecurityGroups"]
    seen = {g["GroupId"]: {t["Key"]: t["Value"] for t in g.get("Tags", []) if t["Key"] == key}
            for g in groups}
    want = {holders["blue"]: {}, holders["green"]: {key: "green"}, holders[""]: {}}
    assert seen == want, (
        f"DescribeSecurityGroups shows {seen!r} for the deleted key, expected only the green group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
