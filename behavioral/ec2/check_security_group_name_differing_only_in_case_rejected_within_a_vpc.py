"""security-group-name-differing-only-in-case-rejected-within-a-vpc."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "security-group-name-differing-only-in-case-rejected-within-a-vpc"
GROUP = "naming"
SERVICES = ["ec2"]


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


def _vpc_group_names(ec2, vpc_id: str) -> dict[str, str]:
    """Every security group in ``vpc_id``, name to id."""
    pages = ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )
    return {g["GroupName"]: g["GroupId"] for page in pages for g in page["SecurityGroups"]}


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
    """Security group names are unique per VPC without regard to case: an upper-cased twin of an
    existing name is refused as a duplicate in that VPC, and is accepted in a different VPC.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html
    """
    ec2 = ctx.client("ec2")
    tag_value = ctx.unique_name("sim2real-sgcase-")
    marker = [{"Key": "sim2real", "Value": tag_value}]
    original = tag_value.replace("sim2real", "Sim2Real-Mixed")
    shouted = original.upper()
    assert shouted != original, f"the two spellings must differ in case: {original!r}"

    def make_vpc(cidr: str) -> str:
        vpc_id = ec2.create_vpc(
            CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}]
        )["Vpc"]["VpcId"]
        assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned the id {vpc_id!r}"
        ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
        return vpc_id

    def create(group_name: str, vpc_id: str) -> str:
        group_id = ec2.create_security_group(
            GroupName=group_name,
            Description="case of a name",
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

    home = make_vpc("10.62.0.0/16")
    other = make_vpc("10.63.0.0/16")

    original_id = create(original, home)
    keep(original_id)
    _settled(lambda: _vpc_group_names(ec2, home), lambda m: original in m, "the original group")

    # A second, differently spelled name in the same VPC is accepted: only case links the twin.
    sibling = tag_value.replace("sim2real", "sibling")
    sibling_id = create(sibling, home)
    keep(sibling_id)
    assert sibling_id != original_id, f"a second name returned the first group's id {sibling_id!r}"
    listed = _settled(
        lambda: _vpc_group_names(ec2, home), lambda m: sibling in m, "the differently named group"
    )
    assert listed[sibling] == sibling_id, f"the second name lists as {listed[sibling]!r}"

    code, message = _refusal(lambda: create(shouted, home))
    assert code == "InvalidGroup.Duplicate", f"an upper-cased twin was refused with {code!r}"
    assert message == f"The security group '{shouted}' already exists for VPC '{home}'", (
        f"an upper-cased twin was refused with the message {message!r}"
    )

    in_home = _vpc_group_names(ec2, home)
    assert in_home.get(original) == original_id, (
        f"the original group no longer reads back under its own spelling: {sorted(in_home)!r}"
    )
    assert shouted not in in_home, f"the refused spelling exists in the VPC: {sorted(in_home)!r}"

    elsewhere_id = create(shouted, other)
    keep(elsewhere_id)
    assert elsewhere_id not in (original_id, sibling_id), (
        f"the second VPC's group reused an existing id {elsewhere_id!r}"
    )
    in_other = _settled(
        lambda: _vpc_group_names(ec2, other), lambda m: shouted in m, "the second VPC's group"
    )
    assert in_other.get(shouted) == elsewhere_id, (
        f"the upper-cased name was not stored as given in a second VPC: {sorted(in_other)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
