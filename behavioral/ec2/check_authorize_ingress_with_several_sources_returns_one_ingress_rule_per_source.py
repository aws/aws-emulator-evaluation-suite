"""authorize-ingress-with-several-sources-returns-one-ingress-rule-per-source."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-ingress-with-several-sources-returns-one-ingress-rule-per-source"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

PORT = 8443
FIRST_RANGE = "198.51.100.0/24"
SECOND_RANGE = "203.0.113.0/24"

_RULE_ID = re.compile(r"sgr-[0-9a-f]{17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _source(rule: dict) -> str:
    """The one source a security group rule names: a CIDR or a referenced group id."""
    if rule.get("CidrIpv4"):
        return rule["CidrIpv4"]
    return rule["ReferencedGroupInfo"]["GroupId"]


def _group_rules(ec2, sg_id: str) -> dict[str, dict]:
    """Every rule of the group, by rule id, over all pages."""
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [sg_id]}]
    )
    return {r["SecurityGroupRuleId"]: r for p in pages for r in p["SecurityGroupRules"]}


def _aggregate(ec2, sg_id: str) -> tuple[list[str], list[str]]:
    """The group's ingress CIDRs and referenced group ids, as DescribeSecurityGroups shows them."""
    perms = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]["IpPermissions"]
    return (sorted(r["CidrIp"] for p in perms for r in p.get("IpRanges", [])),
            sorted(g["GroupId"] for p in perms for g in p.get("UserIdGroupPairs", [])))


def _until(read, ok, *, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok(value)``; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s, last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One ingress permission naming two CIDRs and a group yields three IsEgress=false rules,
    each readable and revocable by its own id: every revoke drops that source alone from the
    rule listing and the aggregated permission, while the others and the egress rule stay.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.40.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-multisrc-"),
        Description="rules per source",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", sg_id), f"GroupId {sg_id!r} has the wrong form"
    egress_before = _until(lambda: _group_rules(ec2, sg_id), lambda rs: len(rs) == 1)
    assert [r["IsEgress"] for r in egress_before.values()] == [True], (
        f"a new group should hold only its default egress rule, got {egress_before!r}"
    )

    resp = ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": PORT, "ToPort": PORT,
            "IpRanges": [{"CidrIp": FIRST_RANGE, "Description": "first"},
                         {"CidrIp": SECOND_RANGE}],
            "UserIdGroupPairs": [{"GroupId": sg_id}],
        }],
        TagSpecifications=[{"ResourceType": "security-group-rule",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    assert resp["Return"] is True, f"Return was {resp.get('Return')!r}"
    returned = resp["SecurityGroupRules"]
    assert len(returned) == 3, f"expected one rule per source (3), got {len(returned)}: {returned!r}"
    assert [r["IsEgress"] for r in returned] == [False, False, False], (
        f"ingress rules came back with IsEgress {[r['IsEgress'] for r in returned]!r}"
    )
    ids = [r["SecurityGroupRuleId"] for r in returned]
    assert all(_RULE_ID.fullmatch(i) for i in ids), f"rule ids have the wrong form: {ids!r}"
    assert len(set(ids)) == 3, f"rule ids are not distinct: {ids!r}"
    by_source = {_source(r): r for r in returned}
    assert set(by_source) == {FIRST_RANGE, SECOND_RANGE, sg_id}, (
        f"returned rules name sources {sorted(by_source)!r}"
    )
    for r in returned:
        assert (r["GroupId"], r["GroupOwnerId"], r["IpProtocol"], r["FromPort"], r["ToPort"]) == (
            sg_id, ctx.account, "tcp", PORT, PORT
        ), f"rule {r['SecurityGroupRuleId']} came back as {r!r}"
        assert r["Tags"] == [{"Key": "sim2real", "Value": CHECK}], f"rule tags were {r['Tags']!r}"
    assert by_source[FIRST_RANGE].get("Description") == "first", (
        f"first range description is {by_source[FIRST_RANGE].get('Description')!r}"
    )
    assert by_source[sg_id]["ReferencedGroupInfo"]["UserId"] == ctx.account, (
        "the group source does not name this account"
    )

    by_id = ec2.describe_security_group_rules(SecurityGroupRuleIds=ids)["SecurityGroupRules"]
    assert {r["SecurityGroupRuleId"]: (r["IsEgress"], _source(r)) for r in by_id} == {
        r["SecurityGroupRuleId"]: (False, _source(r)) for r in returned
    }, f"describe by id disagrees with the authorize answer: {by_id!r}"

    listed = _until(lambda: _group_rules(ec2, sg_id), lambda rs: set(ids) <= set(rs))
    egress_ids = {i for i, r in listed.items() if r["IsEgress"]}
    assert egress_ids == set(egress_before), (
        f"egress rules changed to {sorted(egress_ids)!r} after an ingress authorize"
    )
    assert set(listed) == set(ids) | egress_ids, f"group lists rules {sorted(listed)!r}"

    perms = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]["IpPermissions"]
    assert len(perms) == 1, f"three sources on one port should stay one permission: {perms!r}"
    assert _aggregate(ec2, sg_id) == ([FIRST_RANGE, SECOND_RANGE], [sg_id]), (
        f"the aggregated permission is {perms!r}"
    )

    kept = set(ids)
    for source, ranges_left, groups_left in (
        (SECOND_RANGE, [FIRST_RANGE], [sg_id]),
        (sg_id, [FIRST_RANGE], []),
        (FIRST_RANGE, [], []),
    ):
        dropped = by_source[source]["SecurityGroupRuleId"]
        kept.discard(dropped)
        revoked = ec2.revoke_security_group_ingress(GroupId=sg_id, SecurityGroupRuleIds=[dropped])
        assert revoked["Return"] is True, f"revoke of the {source} rule by id answered {revoked!r}"
        code, msg = _refusal(
            lambda d=dropped: ec2.describe_security_group_rules(SecurityGroupRuleIds=[d])
        )
        assert code == "InvalidSecurityGroupRuleId.NotFound", (
            f"reading the revoked {source} rule answered {code!r}"
        )
        assert msg == f"The security group rule ID '{dropped}' does not exist", (
            f"reading the revoked {source} rule answered message {msg!r}"
        )
        remaining = _until(lambda: _group_rules(ec2, sg_id), lambda rs, d=dropped: d not in rs)
        assert set(remaining) == kept | egress_ids, (
            f"after revoking the {source} rule the group lists {sorted(remaining)!r}"
        )
        _until(lambda: _aggregate(ec2, sg_id),
               lambda agg, w=(ranges_left, groups_left): agg == w)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
