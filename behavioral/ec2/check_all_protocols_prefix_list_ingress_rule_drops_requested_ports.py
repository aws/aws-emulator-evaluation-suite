"""all-protocols-prefix-list-ingress-rule-drops-requested-ports."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "all-protocols-prefix-list-ingress-rule-drops-requested-ports"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_VPC_CIDR = "10.76.0.0/16"
_PEER_CIDR = "198.51.100.0/24"
_RULE_NOTE = "all traffic from partner list"
_RULE_ID = re.compile(r"sgr-[0-9a-f]{8,17}")
_PL_ID = re.compile(r"pl-[0-9a-f]{8,17}")


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _undo(fn, *gone: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""
    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_it


def _until(read, done, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _ingress_rules(ec2, sg_id: str) -> list:
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [sg_id]}])
    return [r for p in pages for r in p["SecurityGroupRules"] if not r["IsEgress"]]


def _all_traffic(pl_id: str, from_port: int, to_port: int) -> list:
    return [{"IpProtocol": "-1", "FromPort": from_port, "ToPort": to_port,
             "PrefixListIds": [{"PrefixListId": pl_id, "Description": _RULE_NOTE}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An all-protocols (-1) ingress rule from a prefix list ignores the requested port range: it
    reads back as -1/-1 with the PrefixListId, and the same rule with other ports is a duplicate.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgall-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    pl_id = ec2.create_managed_prefix_list(
        PrefixListName=name, AddressFamily="IPv4", MaxEntries=1,
        Entries=[{"Cidr": _PEER_CIDR, "Description": "documentation range"}],
        TagSpecifications=_tag_spec("prefix-list", name),
    )["PrefixList"]["PrefixListId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_managed_prefix_list(PrefixListId=pl_id),
                         "InvalidPrefixListID.NotFound"))
    assert _PL_ID.fullmatch(pl_id), f"the prefix list id reads {pl_id!r}"
    _until(lambda: ec2.describe_managed_prefix_lists(PrefixListIds=[pl_id])["PrefixLists"][0]["State"],
           lambda s: s == "create-complete", f"prefix list {pl_id} to reach create-complete")

    sg_id = ec2.create_security_group(GroupName=name, Description="all traffic from a prefix list",
                                      VpcId=vpc_id,
                                      TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))

    added = ec2.authorize_security_group_ingress(GroupId=sg_id,
                                                 IpPermissions=_all_traffic(pl_id, 22, 22))
    assert added["Return"] is True, f"AuthorizeSecurityGroupIngress returned {added['Return']!r}"
    assert len(added["SecurityGroupRules"]) == 1, (
        f"one permission produced {len(added['SecurityGroupRules'])} rules"
    )
    rule = added["SecurityGroupRules"][0]
    rule_id = rule["SecurityGroupRuleId"]
    assert _RULE_ID.fullmatch(rule_id), f"the new rule id reads {rule_id!r}"
    got = (rule["GroupId"], rule["IsEgress"], rule["IpProtocol"], rule["FromPort"],
           rule["ToPort"], rule.get("PrefixListId"), rule.get("CidrIpv4"), rule.get("Description"))
    want = (sg_id, False, "-1", -1, -1, pl_id, None, _RULE_NOTE)
    assert got == want, f"the added rule reads {got!r}; expected {want!r} with the ports 22-22 dropped"

    listed = _until(lambda: _ingress_rules(ec2, sg_id), lambda rs: len(rs) >= 1,
                    f"the ingress rule of {sg_id} to list")
    assert [(r["SecurityGroupRuleId"], r["IpProtocol"], r["FromPort"], r["ToPort"],
             r.get("PrefixListId")) for r in listed] == [(rule_id, "-1", -1, -1, pl_id)], (
        f"DescribeSecurityGroupRules lists the ingress rules as {listed!r}"
    )

    group = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    perms = group["IpPermissions"]
    assert len(perms) == 1, f"the group carries {len(perms)} ingress permissions: {perms!r}"
    perm = perms[0]
    assert (perm["IpProtocol"], "FromPort" in perm, "ToPort" in perm) == ("-1", False, False), (
        f"the group's permission reads {perm!r}; expected protocol -1 with no port keys"
    )
    assert perm["PrefixListIds"] == [{"PrefixListId": pl_id, "Description": _RULE_NOTE}], (
        f"the group's permission names prefix lists {perm['PrefixListIds']!r}"
    )
    assert (perm["IpRanges"], perm["Ipv6Ranges"], perm["UserIdGroupPairs"]) == ([], [], []), (
        f"the permission carries other peers: {perm!r}"
    )

    try:
        again = ec2.authorize_security_group_ingress(GroupId=sg_id,
                                                     IpPermissions=_all_traffic(pl_id, 443, 443))
    except ClientError as exc:
        err = exc.response["Error"]
        code, msg = err["Code"], err["Message"]
    else:
        raise AssertionError(f"the same -1 rule with ports 443-443 was added again: {again!r}")
    assert (code, msg) == ("InvalidPermission.Duplicate",
                         f'the specified rule "peer: {pl_id}, ALL, ALLOW" already exists'), (
        f"re-adding the -1 rule with other ports was answered {code!r}: {msg!r}"
    )

    after = _ingress_rules(ec2, sg_id)
    assert [r["SecurityGroupRuleId"] for r in after] == [rule_id], (
        f"after the refused duplicate the group lists ingress rules {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
