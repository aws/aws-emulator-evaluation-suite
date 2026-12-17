"""ingress-batch-with-one-duplicate-permission-is-rejected-whole."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingress-batch-with-one-duplicate-permission-is-rejected-whole"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_EXISTING = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "203.0.113.0/24"}]}
_NEW = {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
        "IpRanges": [{"CidrIp": "192.0.2.0/24"}]}


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _undo(fn, *gone: str):
    """Run a delete; only the resource's own not-found codes count as already done."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _shaped(value, pattern: str, what: str):
    """Return ``value`` once it matches the id shape AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not match {pattern}"
    )
    return value


def _refusal(fn):
    """(code, message) of the refusal; a call that goes through fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _ports(ec2, group_id: str) -> list:
    """(FromPort, CidrIpv4) of every ingress rule, through DescribeSecurityGroupRules."""
    out = []
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        out += [(r["FromPort"], r.get("CidrIpv4")) for r in page["SecurityGroupRules"]
                if not r["IsEgress"]]
    return sorted(out)


def _until(read, done, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ingress request whose second permission duplicates an existing rule is refused whole:
    its new first permission is not added, and sent alone afterwards it is accepted.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgdup-")

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=_tagged("vpc", name))["Vpc"][
        "VpcId"
    ]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the new VPC id")

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real duplicate in a batch", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(
        _undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    _shaped(group_id, r"sg-[0-9a-f]{8,17}", "the new security group id")

    first = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[_EXISTING])
    assert first.get("Return") is True, f"the first grant returned {first!r}"
    _until(lambda: _ports(ec2, group_id), lambda p: p == [(22, "203.0.113.0/24")],
           "the existing ssh rule being listed")

    code, message = _refusal(
        lambda: ec2.authorize_security_group_ingress(
            GroupId=group_id, IpPermissions=[_NEW, _EXISTING]
        )
    )
    assert (code, message) == (
        "InvalidPermission.Duplicate",
        'the specified rule "peer: 203.0.113.0/24, TCP, from port: 22, to port: 22, ALLOW" '
        "already exists",
    ), f"the batch with a duplicate was refused with {code!r}: {message!r}"

    after_refusal = _ports(ec2, group_id)
    assert after_refusal == [(22, "203.0.113.0/24")], (
        f"the refused batch should add nothing, the group's ingress rules are {after_refusal!r}"
    )

    # The new permission alone succeeds; had the refused batch added it, this would be a duplicate.
    alone = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[_NEW])
    added = [(r["FromPort"], r.get("CidrIpv4")) for r in alone.get("SecurityGroupRules", [])]
    assert added == [(8443, "192.0.2.0/24")], f"the lone grant added {added!r}"

    final = _until(lambda: _ports(ec2, group_id), lambda p: len(p) == 2,
                   "both rules being listed")
    assert final == [(22, "203.0.113.0/24"), (8443, "192.0.2.0/24")], (
        f"the group's ingress rules ended as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
