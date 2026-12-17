"""security-group-name-over-255-characters-or-sg-prefix-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "security-group-name-over-255-characters-or-sg-prefix-rejected"
GROUP = "naming"
SERVICES = ["ec2"]

_MAX_NAME = 255


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateSecurityGroup to be refused, it returned {result!r}")


def _groups_named(ec2, vpc_id: str, group_name: str) -> list[str]:
    """Ids of the groups in ``vpc_id`` called ``group_name``, matched here: a filter value is
    capped at 255 characters."""
    pages = ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )
    return [
        g["GroupId"]
        for page in pages
        for g in page["SecurityGroups"]
        if g["GroupName"] == group_name
    ]


def _settled(read, done, what: str, budget_s: float = 60.0):
    """Re-read until ``done(value)``: a new group can take a moment to appear in reads."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s} s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security group name of exactly 255 characters is stored whole, while 256 characters or a
    lower-case sg- prefix is refused and creates nothing; a name with sg- later on, or SG-, is valid.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSecurityGroup.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-sgname-")
    marker = [{"Key": "sim2real", "Value": base}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}],
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned the id {vpc_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    def create(group_name: str) -> str:
        group_id = ec2.create_security_group(
            GroupName=group_name,
            Description="naming bounds",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
        )["GroupId"]
        assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"CreateSecurityGroup returned {group_id!r}"
        return group_id

    def keep(group_id: str) -> None:
        ctx.on_cleanup(
            _teardown(
                lambda gid=group_id: ec2.delete_security_group(GroupId=gid),
                "InvalidGroup.NotFound",
            )
        )

    at_limit = base + "n" * (_MAX_NAME - len(base))
    assert len(at_limit) == _MAX_NAME, f"built a {len(at_limit)}-character name, not {_MAX_NAME}"
    at_limit_id = create(at_limit)
    keep(at_limit_id)
    stored = _settled(
        lambda: _groups_named(ec2, vpc_id, at_limit), bool, "the 255-character group"
    )
    assert stored == [at_limit_id], f"the 255-character name names {stored!r}, not the new group"
    stored = ec2.describe_security_groups(GroupIds=[at_limit_id])["SecurityGroups"][0]["GroupName"]
    assert stored == at_limit, (
        f"a {_MAX_NAME}-character name read back as {len(stored)} characters: {stored!r}"
    )

    too_long = at_limit + "n"
    got = _refusal(lambda: create(too_long))
    assert got == (
        "InvalidParameterValue",
        f"Value ({too_long}) for parameter GroupName is invalid. "
        f"Length exceeds maximum of {_MAX_NAME}.",
    ), f"a {len(too_long)}-character GroupName was refused with {got!r}"
    assert _groups_named(ec2, vpc_id, too_long) == [], "the refused 256-character name exists"

    prefixed = "sg-" + base
    got = _refusal(lambda: create(prefixed))
    assert got == (
        "InvalidParameterValue",
        f"Value ({prefixed}) for parameter GroupName is invalid. "
        "Group names may not be in the format sg-*.",
    ), f"a GroupName starting with sg- was refused with {got!r}"
    assert _groups_named(ec2, vpc_id, prefixed) == [], "the refused sg- name exists"

    seen = {at_limit_id}
    for neighbour in ("x-sg-" + base, "SG-" + base):
        neighbour_id = create(neighbour)
        assert neighbour_id not in seen, f"{neighbour!r} returned an existing id {neighbour_id!r}"
        seen.add(neighbour_id)
        keep(neighbour_id)
        found = _settled(
            lambda n=neighbour: _groups_named(ec2, vpc_id, n), bool, f"the group {neighbour!r}"
        )
        assert found == [neighbour_id], (
            f"the valid name {neighbour!r} reads back as {found!r}, not its own group"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
