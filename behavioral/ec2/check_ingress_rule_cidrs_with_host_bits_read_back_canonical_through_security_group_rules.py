"""ingress-rule-cidrs-with-host-bits-read-back-canonical-through-security-group-rules."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ingress-rule-cidrs-with-host-bits-read-back-canonical-through-security-group-rules'
GROUP = 'security-group-rules'
SERVICES = ['ec2']

_V4_SENT = "198.51.100.77/24"
_V4_CANON = "198.51.100.0/24"
_V6_SENT = "2001:DB8:0:0:0:0:0:1/64"
_V6_CANON = "2001:db8::/64"


def _teardown(undo, *not_found):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _tagged(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _ingress_rules(ec2, group_id):
    rules = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
            Filters=[{"Name": "group-id", "Values": [group_id]}]):
        rules += [r for r in page["SecurityGroupRules"] if not r["IsEgress"]]
    return rules


def _cidrs(rules):
    return sorted(((r.get("CidrIpv4") or ""), (r.get("CidrIpv6") or "")) for r in rules)


def _until(read, ok, what, budget_s=120.0):
    """Poll ``read`` until ``ok`` holds for its answer; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """IPv4 and IPv6 ingress sources with host bits set are stored in canonical form: the
    authorize answer, DescribeSecurityGroupRules and DescribeSecurityGroups all report it, and
    re-adding the canonical form is refused as a duplicate.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-canon-")
    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16",
                         TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    group = ec2.create_security_group(GroupName=name, Description="sim2real canonical cidr",
                                      VpcId=vpc, TagSpecifications=_tagged("security-group", name))
    gid = group["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=gid),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", gid), f"CreateSecurityGroup returned {gid!r}"

    answer = ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
        "IpRanges": [{"CidrIp": _V4_SENT}], "Ipv6Ranges": [{"CidrIpv6": _V6_SENT}]}])
    returned = answer["SecurityGroupRules"]
    expected = sorted([(_V4_CANON, ""), ("", _V6_CANON)])
    assert _cidrs(returned) == expected, (
        f"the authorize answer reported sources {_cidrs(returned)!r}, expected {expected!r}"
    )
    rule_ids = {r["SecurityGroupRuleId"] for r in returned}
    assert all(re.fullmatch(r"sgr-[0-9a-f]{17}", i) for i in rule_ids), f"rule ids {rule_ids!r}"

    listed = _until(lambda: _ingress_rules(ec2, gid),
                    lambda got: {r["SecurityGroupRuleId"] for r in got} == rule_ids,
                    "DescribeSecurityGroupRules listing both new rules")
    assert _cidrs(listed) == expected, (
        f"DescribeSecurityGroupRules reported sources {_cidrs(listed)!r}, expected {expected!r}"
    )
    by_id = ec2.describe_security_group_rules(SecurityGroupRuleIds=sorted(rule_ids))
    assert _cidrs(by_id["SecurityGroupRules"]) == expected, (
        f"a read by rule id reported {_cidrs(by_id['SecurityGroupRules'])!r}"
    )

    perms = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    v4 = [r["CidrIp"] for p in perms for r in p.get("IpRanges", [])]
    v6 = [r["CidrIpv6"] for p in perms for r in p.get("Ipv6Ranges", [])]
    assert (v4, v6) == ([_V4_CANON], [_V6_CANON]), (
        f"DescribeSecurityGroups reported {v4!r} and {v6!r}"
    )

    code, message = _refusal(lambda: ec2.authorize_security_group_ingress(
        GroupId=gid, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
                                     "IpRanges": [{"CidrIp": _V4_CANON}]}]))
    assert (code, message) == (
        "InvalidPermission.Duplicate",
        f"the specified rule \"peer: {_V4_CANON}, TCP, from port: 8443, to port: 8443, "
        f"ALLOW\" already exists",
    ), f"re-adding the canonical IPv4 source answered {code!r}: {message!r}"
    after = _ingress_rules(ec2, gid)
    assert {r["SecurityGroupRuleId"] for r in after} == rule_ids, (
        f"the refused duplicate changed the rule set to {_cidrs(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
