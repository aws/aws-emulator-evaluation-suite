"""authorize-ingress-malformed-group-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-ingress-malformed-group-id-rejected"
GROUP = "security-groups"
SERVICES = ["ec2"]

_TAGS = [{"Key": "sim2real", "Value": "sg-malformed-id"}]
_RULE = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
          "IpRanges": [{"CidrIp": "10.20.0.0/16"}]}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ingress(ec2, group_id: str) -> list:
    rules = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    ):
        rules.extend(r for r in page["SecurityGroupRules"] if not r["IsEgress"])
    return rules


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupIngress names a GroupId that is not a security group id shape with
    InvalidGroupId.Malformed, apart from a well-formed unknown id's InvalidGroup.NotFound; the
    same rule on the real group is then accepted and read back.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.20.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VpcId has an unexpected shape: {vpc_id!r}"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sgmal-"),
        Description="sim2real malformed group id refusal",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), f"GroupId has an unexpected shape: {group_id!r}"

    malformed = "sg-" + "q" * 17
    got = _refusal(lambda: ec2.authorize_security_group_ingress(GroupId=malformed, IpPermissions=_RULE))
    want = ("InvalidGroupId.Malformed", f"The security-group ID '{malformed}' is malformed")
    assert got == want, (
        f"a GroupId of the wrong shape gave {got!r}"
    )

    # A well-formed id that names no group: one this check creates and deletes.
    unknown = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sggone-"),
        Description="sim2real deleted group id",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=unknown),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", unknown), f"GroupId has an unexpected shape: {unknown!r}"
    assert unknown != group_id, "the second group was given the first group's id"
    ec2.delete_security_group(GroupId=unknown)
    deadline = time.monotonic() + 60
    while True:
        try:
            still = ec2.describe_security_groups(GroupIds=[unknown])["SecurityGroups"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise
            break
        assert time.monotonic() < deadline, f"the deleted group still reads as {still!r}"
        time.sleep(2)
    got = _refusal(lambda: ec2.authorize_security_group_ingress(GroupId=unknown, IpPermissions=_RULE))
    want = ("InvalidGroup.NotFound", f"The security group '{unknown}' does not exist")
    assert got == want, (
        f"a well-formed GroupId that names no group gave {got!r}"
    )

    before = _ingress(ec2, group_id)
    assert before == [], f"the new group already holds ingress rules: {before!r}"

    added = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_RULE)
    assert added["Return"] is True, f"the authorize on the real group returned {added!r}"
    deadline = time.monotonic() + 60
    while True:
        after = _ingress(ec2, group_id)
        if after:
            break
        assert time.monotonic() < deadline, "the accepted ingress rule never appeared"
        time.sleep(2)
    shape = [(r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")) for r in after]
    assert shape == [("tcp", 443, 443, "10.20.0.0/16")], f"the group holds ingress rules {shape!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
