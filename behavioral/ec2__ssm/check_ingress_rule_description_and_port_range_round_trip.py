"""ingress-rule-description-and-port-range-round-trip."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ingress-rule-description-and-port-range-round-trip"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

_DESCRIPTION = "Allow SSH from VPC CIDR"
_VPC_CIDR = "10.0.0.0/16"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An authorized SSH ingress rule round-trips its per-CIDR Description and its from/to port
    pair through two independent read paths, and the rule-level API also mints a stable rule id
    that the same rule is later listed under.
    """
    ec2 = ctx.client("ec2")
    created = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=[{
        "ResourceType": "vpc",
        "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}],
    }])["Vpc"]
    vpc_id = created["VpcId"]
    cidr = created["CidrBlock"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=vpc_id))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    name = ctx.unique_name("sim2real-scn-vpcssh-")
    gid = ec2.create_security_group(
        GroupName=name, Description="sim2real carved Ec2SshSecurityGroup",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=gid))

    authorized = ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": cidr, "Description": _DESCRIPTION}]}])
    minted = [r["SecurityGroupRuleId"] for r in authorized["SecurityGroupRules"]]
    assert len(minted) == 1, (
        f"authorizing one CIDR on one port mints exactly one rule id, got {minted!r}"
    )

    perms = _describe_groups(ec2, [gid])[0]["IpPermissions"]
    assert len(perms) == 1, f"the group carries exactly one ingress permission, got {perms!r}"
    perm = perms[0]
    assert (perm["IpProtocol"], perm["FromPort"], perm["ToPort"]) == ("tcp", 22, 22), (
        f"the declared tcp/22-22 triple must survive; got "
        f"{(perm['IpProtocol'], perm.get('FromPort'), perm.get('ToPort'))!r}"
    )
    assert len(perm["IpRanges"]) == 1, (
        f"IpPermissions[0].IpRanges stays a one-element list of maps; got {perm['IpRanges']!r}"
    )
    assert perm["IpRanges"][0]["CidrIp"] == cidr, (
        f"the rule must name the VPC's own CIDR {cidr!r}; got {perm['IpRanges'][0]['CidrIp']!r}"
    )
    assert perm["IpRanges"][0].get("Description") == _DESCRIPTION, (
        f"the per-CIDR Description is a declared value and must round-trip; got "
        f"{perm['IpRanges'][0].get('Description')!r}"
    )
    assert perm["UserIdGroupPairs"] == [] and perm["PrefixListIds"] == [], (
        f"a CIDR-only rule leaves the peer lists EMPTY rather than absent; got "
        f"UserIdGroupPairs={perm['UserIdGroupPairs']!r} PrefixListIds={perm['PrefixListIds']!r}"
    )

    ingress = [r for r in _describe_rules(ec2, gid) if not r["IsEgress"]]
    assert len(ingress) == 1, (
        f"describe_security_group_rules reports exactly one ingress rule; got "
        f"{[r['SecurityGroupRuleId'] for r in ingress]!r}"
    )
    rule = ingress[0]
    assert rule["SecurityGroupRuleId"] == minted[0], (
        f"the rule id AuthorizeSecurityGroupIngress minted ({minted[0]!r}) must be the id the rule "
        f"is later listed under; got {rule['SecurityGroupRuleId']!r}"
    )
    assert rule.get("Description") == _DESCRIPTION, (
        f"the description must be visible through the rule-level API too; got "
        f"{rule.get('Description')!r}"
    )
    assert (rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule["CidrIpv4"]) == \
        ("tcp", 22, 22, cidr), (
        f"the rule-level view must agree with the permission-level one; got "
        f"{(rule['IpProtocol'], rule['FromPort'], rule['ToPort'], rule['CidrIpv4'])!r}"
    )


# ===== helpers =====
def _describe_groups(ec2, group_ids: list[str]) -> list[dict]:
    out: list[dict] = []
    for page in ec2.get_paginator("describe_security_groups").paginate(GroupIds=group_ids):
        out.extend(page["SecurityGroups"])
    return out


def _describe_rules(ec2, group_id: str) -> list[dict]:
    out: list[dict] = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
            Filters=[{"Name": "group-id", "Values": [group_id]}]):
        out.extend(page["SecurityGroupRules"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
