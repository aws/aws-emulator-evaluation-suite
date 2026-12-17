"""security-group-delete-rejected-until-vpc-association-is-disassociated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-delete-rejected-until-vpc-association-is-disassociated"
GROUP = "security-group-vpc-associations"
SERVICES = ["ec2"]


def _tagged(resource_type: str, name: str) -> list:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal_when_gone(read, what: str, budget_s: float) -> tuple[str, str]:
    """Repeat ``read`` until it is refused and return the refusal as ``(code, message)``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            value = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still answered after {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _associations(ec2, group_id: str, by: str = "group-id", value: str | None = None) -> list:
    """The associations a filter on ``by`` (the group by default) lists, every page read."""
    pages = ec2.get_paginator("describe_security_group_vpc_associations").paginate(
        Filters=[{"Name": by, "Values": [value or group_id]}])
    return [a for page in pages for a in page["SecurityGroupVpcAssociations"]]


def _delete_when_released(delete, not_found: str, held: str) -> None:
    """Delete, waiting out ``held`` (a dependency still clearing) with bounded backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != held or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _disassociate(ec2, group_id: str, vpc_id: str) -> None:
    """Remove the association if it is still live and wait until it no longer holds the group."""
    live = [a for a in _associations(ec2, group_id)
            if a["VpcId"] == vpc_id and a["State"] in ("associating", "associated")]
    if live:
        ec2.disassociate_security_group_vpc(GroupId=group_id, VpcId=vpc_id)
    _wait_for(lambda: _associations(ec2, group_id),
              lambda assocs: all(a["State"] == "disassociated" for a in assocs),
              "the association clearing", 300.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security group associated with a second VPC cannot be deleted; once disassociated, the
    association leaves the listing from both sides and the same delete removes the group.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgassoc-")
    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 180.0))

    home = ec2.create_vpc(CidrBlock="10.88.0.0/16", TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_vpc(VpcId=home),
                                                 "InvalidVpcID.NotFound", "DependencyViolation"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", home), f"CreateVpc returned an id shaped {home!r}"
    other = ec2.create_vpc(CidrBlock="10.89.0.0/16", TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_vpc(VpcId=other),
                                                 "InvalidVpcID.NotFound", "DependencyViolation"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", other), f"CreateVpc returned an id shaped {other!r}"
    assert other != home, "two CreateVpc calls returned the same id"

    group = ec2.create_security_group(GroupName=name, Description="sim2real association group",
                                      VpcId=home, TagSpecifications=_tagged("security-group", name))
    group_id = group["GroupId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_security_group(GroupId=group_id),
                                                 "InvalidGroup.NotFound",
                                                 "SecurityGroupVpcAssociationExists"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"CreateSecurityGroup returned an id shaped {group_id!r}"

    started = ec2.associate_security_group_vpc(GroupId=group_id, VpcId=other)
    ctx.on_cleanup(lambda: _disassociate(ec2, group_id, other))
    assert started["State"] in ("associating", "associated"), (
        f"AssociateSecurityGroupVpc reported state {started['State']!r}"
    )
    _wait_for(lambda: _associations(ec2, group_id),
              lambda assocs: [(a["VpcId"], a["State"]) for a in assocs] == [(other, "associated")],
              "the association becoming associated", budget)
    from_vpc = _wait_for(
        lambda: [(a["GroupId"], a["State"]) for a in _associations(ec2, group_id, "vpc-id", other)],
        lambda assocs: (group_id, "associated") in assocs, "the second VPC listing the association", budget)
    assert from_vpc == [(group_id, "associated")], (
        f"the vpc-id filter on the second VPC listed {from_vpc!r}"
    )

    refused = _refusal(lambda: ec2.delete_security_group(GroupId=group_id))
    assert refused == (
        "SecurityGroupVpcAssociationExists",
        "You must disassociate all Security Group VPC associations prior to deleting a Security Group.",
    ), f"deleting an associated security group answered {refused!r}"
    still = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert [g["GroupId"] for g in still] == [group_id], f"the refused delete left groups {still!r}"
    held = [(a["VpcId"], a["State"]) for a in _associations(ec2, group_id)]
    assert held == [(other, "associated")], f"after the refused delete the associations read {held!r}"

    ec2.disassociate_security_group_vpc(GroupId=group_id, VpcId=other)
    # A disassociated entry may list for a while; the settled read holds no entry at all.
    settled = _wait_for(lambda: _associations(ec2, group_id),
                        lambda assocs: not assocs,
                        "the association leaving the listing", budget)
    assert settled == [], f"after disassociation the group's associations read {settled!r}"
    by_vpc = _wait_for(
        lambda: [a for a in _associations(ec2, group_id, "vpc-id", other) if a["GroupId"] == group_id],
        lambda assocs: not assocs, "the second VPC dropping the association", budget)
    assert by_vpc == [], f"the second VPC still lists the group's association: {by_vpc!r}"

    ec2.delete_security_group(GroupId=group_id)
    gone = _refusal_when_gone(lambda: ec2.describe_security_groups(GroupIds=[group_id]),
                              "describing the deleted group", budget)
    assert gone == ("InvalidGroup.NotFound", f"The security group '{group_id}' does not exist"), (
        f"describing the deleted group answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
