"""security-group-association-outlives-its-deleted-vpc-until-disassociated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-association-outlives-its-deleted-vpc-until-disassociated"
GROUP = "security-group-vpc-associations"
SERVICES = ["ec2"]


def _tags(resource_type: str, label: str) -> list:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}]


def _error_of(call) -> tuple[str, str]:
    """The refusal ``call`` raises as ``(code, message)``; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but answered {answer!r}")


def _refused_once_gone(read, label: str, limit_s: float) -> tuple[str, str]:
    """Repeat ``read`` until it is refused, returning that refusal as ``(code, message)``."""
    stop = time.monotonic() + limit_s
    while True:
        try:
            answer = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still answered after {limit_s:.0f}s: {answer!r}")
        time.sleep(2)


def _settle(read, ready, label: str, limit_s: float):
    """Poll ``read`` until ``ready`` accepts its answer, raising with the last answer at the limit."""
    stop = time.monotonic() + limit_s
    while True:
        answer = read()
        if ready(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last answer {answer!r}")
        time.sleep(2)


def _links(ec2, group_id: str) -> list:
    """``(VpcId, State)`` of every association the group lists, across pages."""
    paginator = ec2.get_paginator("describe_security_group_vpc_associations")
    return [(a["VpcId"], a["State"])
            for page in paginator.paginate(Filters=[{"Name": "group-id", "Values": [group_id]}])
            for a in page["SecurityGroupVpcAssociations"]]


def _remove(delete, missing: str, busy: str) -> None:
    """Run ``delete``; ``missing`` means done, ``busy`` is waited out with bounded backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != busy or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _unlink(ec2, group_id: str, vpc_id: str) -> None:
    """Disassociate the group from ``vpc_id`` if still linked, then wait for the link to clear."""
    if any(v == vpc_id and s in ("associating", "associated") for v, s in _links(ec2, group_id)):
        try:
            ec2.disassociate_security_group_vpc(GroupId=group_id, VpcId=vpc_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                raise
    _settle(lambda: _links(ec2, group_id), lambda links: not links, "the link clearing", 300.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A VPC a security group is associated with can still be deleted, but the association stays and
    still blocks deleting the group until a disassociate naming the deleted VPC removes it.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-sgvpcdel-")
    remaining = ctx.time_left()
    limit = 300.0 if remaining is None else max(30.0, min(300.0, remaining - 180.0))

    owner_vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=_tags("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_vpc(VpcId=owner_vpc),
                                   "InvalidVpcID.NotFound", "DependencyViolation"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", owner_vpc), f"CreateVpc returned an id shaped {owner_vpc!r}"
    linked_vpc = ec2.create_vpc(CidrBlock="10.92.0.0/16", TagSpecifications=_tags("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_vpc(VpcId=linked_vpc),
                                   "InvalidVpcID.NotFound", "DependencyViolation"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", linked_vpc), f"CreateVpc returned an id shaped {linked_vpc!r}"
    assert linked_vpc != owner_vpc, "two CreateVpc calls returned the same id"

    group_id = ec2.create_security_group(
        GroupName=label, Description="sim2real linked group", VpcId=owner_vpc,
        TagSpecifications=_tags("security-group", label))["GroupId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_security_group(GroupId=group_id),
                                   "InvalidGroup.NotFound", "SecurityGroupVpcAssociationExists"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"CreateSecurityGroup returned an id shaped {group_id!r}"

    ec2.associate_security_group_vpc(GroupId=group_id, VpcId=linked_vpc)
    ctx.on_cleanup(lambda: _unlink(ec2, group_id, linked_vpc))
    _settle(lambda: _links(ec2, group_id), lambda links: links == [(linked_vpc, "associated")],
            "the association becoming associated", limit)
    listed = _settle(
        lambda: [g["GroupId"] for page in ec2.get_paginator("get_security_groups_for_vpc").paginate(
            VpcId=linked_vpc) for g in page["SecurityGroupForVpcs"]],
        lambda ids: group_id in ids, "the linked VPC listing the group", limit)
    assert group_id in listed, f"GetSecurityGroupsForVpc on the linked VPC listed {listed!r}"

    ec2.delete_vpc(VpcId=linked_vpc)
    gone = _refused_once_gone(lambda: ec2.describe_vpcs(VpcIds=[linked_vpc]),
                              "describing the deleted VPC", limit)
    assert gone == ("InvalidVpcID.NotFound", f"The vpc ID '{linked_vpc}' does not exist"), (
        f"describing the deleted VPC answered {gone!r}"
    )

    links = _links(ec2, group_id)
    assert links == [(linked_vpc, "associated")], (
        f"after its VPC was deleted the group lists associations {links!r}"
    )
    refused = _error_of(lambda: ec2.delete_security_group(GroupId=group_id))
    assert refused == (
        "SecurityGroupVpcAssociationExists",
        "You must disassociate all Security Group VPC associations prior to deleting a Security Group.",
    ), f"deleting the group whose associated VPC is gone answered {refused!r}"
    kept = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert [g["GroupId"] for g in kept] == [group_id], f"the refused delete left {kept!r}"

    ec2.disassociate_security_group_vpc(GroupId=group_id, VpcId=linked_vpc)
    links = _settle(lambda: _links(ec2, group_id), lambda found: not found,
                    "the association leaving the listing once disassociated", limit)
    assert links == [], f"after disassociation the group still lists {links!r}"

    ec2.delete_security_group(GroupId=group_id)
    absent = _refused_once_gone(lambda: ec2.describe_security_groups(GroupIds=[group_id]),
                                "describing the deleted group", limit)
    assert absent == ("InvalidGroup.NotFound", f"The security group '{group_id}' does not exist"), (
        f"describing the deleted group answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
