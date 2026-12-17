"""authorize-ingress-batch-with-one-malformed-permission-rejected-whole."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-ingress-batch-with-one-malformed-permission-rejected-whole"
GROUP = "security-groups"
SERVICES = ["ec2"]

_BAD_CIDR = "198.51.100.0/33"
_GOOD_CIDR = "198.51.100.128/25"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _permissions(udp_cidr: str) -> list[dict]:
    """A TCP range open to two documentation ranges, then a single UDP port open to ``udp_cidr``."""
    return [
        {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8445,
         "IpRanges": [{"CidrIp": "203.0.113.0/24"}, {"CidrIp": "192.0.2.0/24"}]},
        {"IpProtocol": "udp", "FromPort": 5353, "ToPort": 5353, "IpRanges": [{"CidrIp": udp_cidr}]},
    ]


def _ingress(ec2, gid: str) -> set[tuple]:
    """Every ingress rule of group ``gid`` as (protocol, from, to, cidr), across pages."""
    rules = set()
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [gid]}]
    )
    for page in pages:
        for r in page["SecurityGroupRules"]:
            if not r["IsEgress"]:
                rules.add((r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")))
    return rules


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AuthorizeSecurityGroupIngress batch whose second permission holds a malformed CIDR is refused
    whole: the valid first permission adds no rule; fixed, the same batch adds one rule per range.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-sgbatch-")
    tag_spec = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}
    ]

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    gid = ec2.create_security_group(
        GroupName=label, Description="batch ingress authorization", VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", gid), f"CreateSecurityGroup returned GroupId {gid!r}"

    try:
        accepted = ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=_permissions(_BAD_CIDR))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a batch holding CIDR {_BAD_CIDR} was accepted: {accepted!r}")
    assert got == ("InvalidParameterValue", f"CIDR block {_BAD_CIDR} is malformed"), f"a batch holding CIDR {_BAD_CIDR} gave {got!r}"

    left = _ingress(ec2, gid)
    assert left == set(), f"the refused batch still added ingress rules {sorted(left)!r}"

    added = ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=_permissions(_GOOD_CIDR))
    assert added["Return"] is True, f"the corrected batch returned Return={added.get('Return')!r}"
    rule_ids = [r["SecurityGroupRuleId"] for r in added["SecurityGroupRules"]]
    assert len(rule_ids) == 3 and all(re.fullmatch(r"sgr-[0-9a-f]+", i) for i in rule_ids), (
        f"the corrected batch reported rule ids {rule_ids!r}, expected three sgr- ids"
    )

    want = {
        ("tcp", 8443, 8445, "203.0.113.0/24"),
        ("tcp", 8443, 8445, "192.0.2.0/24"),
        ("udp", 5353, 5353, _GOOD_CIDR),
    }
    deadline = time.monotonic() + 60
    while (now := _ingress(ec2, gid)) != want and time.monotonic() < deadline:
        time.sleep(2)
    assert now == want, f"the group's ingress rules read back as {sorted(now)!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
