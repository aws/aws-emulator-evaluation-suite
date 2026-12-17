"""security-group-icmp-all-types-with-one-code-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-icmp-all-types-with-one-code-rejected"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_SOURCE = "192.0.2.0/24"


def _code_and_message(call):
    """The (code, message) a refused ``call`` raises; an accepted call raises AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {got!r}")


def _guarded(fn, *gone):
    """A cleanup for ``fn`` that treats only the named not-found codes as already deleted."""
    def _go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return _go


def _icmp_rules(ec2, group_id):
    """(FromPort, ToPort) of every ingress icmp rule in the group, across pages."""
    pairs = set()
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
            Filters=[{"Name": "group-id", "Values": [group_id]}]):
        for rule in page["SecurityGroupRules"]:
            if not rule["IsEgress"] and rule["IpProtocol"] == "icmp":
                pairs.add((rule["FromPort"], rule["ToPort"]))
    return pairs


def _icmp(from_port, to_port):
    return [{"IpProtocol": "icmp", "FromPort": from_port, "ToPort": to_port,
             "IpRanges": [{"CidrIp": _SOURCE}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ICMP ingress rule for all types (FromPort -1) with one specific code (ToPort 0) is refused
    and stores nothing, while type 8 code 0 and all types with all codes (-1/-1) are both accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sgicmp-")

    def marks(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "check", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=marks("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned a VpcId of length {len(vpc_id)} not shaped vpc-<hex>"
    group_id = ec2.create_security_group(
        GroupName=label, Description="icmp type and code pairing", VpcId=vpc_id,
        TagSpecifications=marks("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"CreateSecurityGroup returned a GroupId of length {len(group_id)} not shaped sg-<hex>"

    echo = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_icmp(8, 0))
    assert echo["Return"] is True, f"type 8 code 0 answered Return={echo.get('Return')!r}"

    code, message = _code_and_message(
        lambda: ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_icmp(-1, 0)))
    assert (code, message) == ("InvalidParameterValue", "Wildcard ICMP type MUST have wildcard ICMP code"), (
        f"all ICMP types with code 0 was refused with {code!r}: {message!r}"
    )

    deadline = time.monotonic() + 60
    stored = _icmp_rules(ec2, group_id)
    while (8, 0) not in stored and time.monotonic() < deadline:
        time.sleep(1)
        stored = _icmp_rules(ec2, group_id)
    assert stored == {(8, 0)}, f"after the refusal the group holds icmp rules {sorted(stored)!r}"

    every = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_icmp(-1, -1))
    assert every["Return"] is True, f"all types and codes answered Return={every.get('Return')!r}"
    pairs = {(r["FromPort"], r["ToPort"]) for r in every["SecurityGroupRules"]}
    assert pairs == {(-1, -1)}, f"the all-types rule came back as {sorted(pairs)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
