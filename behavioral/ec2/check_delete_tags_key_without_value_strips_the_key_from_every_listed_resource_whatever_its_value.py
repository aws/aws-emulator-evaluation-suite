"""delete-tags-key-without-value-strips-the-key-from-every-listed-resource-whatever-its-value."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-key-without-value-strips-the-key-from-every-listed-resource-whatever-its-value"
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


def _spec(resource_type: str, extra: dict) -> list:
    pairs = [{"Key": "sim2real", "Value": CHECK}] + [{"Key": k, "Value": v} for k, v in extra.items()]
    return [{"ResourceType": resource_type, "Tags": pairs}]


def _rows(ec2, filters: list) -> dict:
    """{resource id: {key: value}} for every DescribeTags row the filters select."""
    out: dict = {}
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        for row in page["Tags"]:
            out.setdefault(row["ResourceId"], {})[row["Key"]] = row["Value"]
    return out


def _poll(read, want, *, budget_s: float = 60.0):
    """Read until ``read()`` equals ``want``; tag writes may show late in DescribeTags."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s DescribeTags gave {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags naming a key with no value removes that key from every listed resource,
    whatever value (empty included) each one held, and leaves their other tags in place.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    key = ctx.unique_name("sim2real-dtk-")

    vpc = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=_spec("vpc", {key: "gamma", "keep": "v"})
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"the VPC id has an unexpected shape ({len(vpc)} chars)"

    groups = {}
    for label, value in (("a", "alpha"), ("b", "")):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-dtk-{label}-"),
            Description="sim2real tag deletion subject",
            VpcId=vpc,
            TagSpecifications=_spec("security-group", {key: value, "keep": label}),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        assert re.fullmatch(r"sg-[0-9a-f]+", gid), f"the security group id has an unexpected shape ({len(gid)} chars)"
        groups[label] = gid

    owned = [vpc, groups["a"], groups["b"]]
    by_key = [{"Name": "resource-id", "Values": owned}, {"Name": "key", "Values": [key]}]
    _poll(lambda: _rows(ec2, by_key),
          {vpc: {key: "gamma"}, groups["a"]: {key: "alpha"}, groups["b"]: {key: ""}})

    resp = ec2.delete_tags(Resources=owned, Tags=[{"Key": key}])
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, f"DeleteTags answered {resp!r}"

    _poll(lambda: _rows(ec2, by_key), {})

    kept = _rows(ec2, [{"Name": "resource-id", "Values": owned}, {"Name": "key", "Values": ["keep"]}])
    want_kept = {vpc: {"keep": "v"}, groups["a"]: {"keep": "a"}, groups["b"]: {"keep": "b"}}
    assert kept == want_kept, f"untargeted tags after the delete were {kept!r}, expected {want_kept!r}"

    described = ec2.describe_security_groups(GroupIds=[groups["a"], groups["b"]])["SecurityGroups"]
    leftover = {g["GroupId"]: sorted(t["Key"] for t in g.get("Tags", [])) for g in described}
    want_keys = {groups["a"]: ["keep", "sim2real"], groups["b"]: ["keep", "sim2real"]}
    assert leftover == want_keys, (
        f"DescribeSecurityGroups shows tag keys {leftover!r} after the delete, expected {want_keys!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
