"""duplicate-ssh-ingress-rule-rejected-and-rule-count-unchanged."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "duplicate-ssh-ingress-rule-rejected-and-rule-count-unchanged"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second rule matching protocol, ports and CIDR but a DIFFERENT description is still refused
    InvalidPermission.Duplicate with the exact message, the stored description and rule count are
    unchanged by the refusal, and a rule differing only in port is accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    cidr = net.cidr
    first_description = "Allow SSH from VPC CIDR"
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": cidr, "Description": first_description}]}

    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-dupssh-"),
        Description="sim2real reference-architectures duplicate-ingress boundary",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=gid))

    # Full setup: the rule really is there before the duplicate is attempted.
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[rule])
    before = _ingress_rule_ids(ec2, gid)
    assert len(before) == 1, f"setup should leave exactly one ingress rule, got {before!r}"

    # Break exactly one thing: same protocol/ports/CIDR, a description that differs from the first.
    got = _error(lambda: ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": cidr, "Description": "a different description, same rule"}]}]))
    expected = ("InvalidPermission.Duplicate",
                f'the specified rule "peer: {cidr}, TCP, from port: 22, to port: 22, ALLOW" already exists')
    assert got == expected, (
        f"a description is not part of a rule's identity: re-authorizing with only the description "
        f"changed must be {expected!r}, got {got!r}"
    )

    # The effect is ABSENT: no second rule was minted, and the ORIGINAL description was not
    # overwritten by the rejected call's description.
    after = _ingress_rule_ids(ec2, gid)
    assert after == before, (
        f"the rejected duplicate must leave the rule set unchanged; it was {before!r} and is now "
        f"{after!r}"
    )
    perms = _groups(ec2, [gid])[0]["IpPermissions"]
    assert len(perms) == 1, f"the group still carries exactly one permission; got {perms!r}"
    assert len(perms[0]["IpRanges"]) == 1, f"the permission still carries exactly one CIDR; got {perms[0]!r}"
    stored_description = perms[0]["IpRanges"][0].get("Description")
    assert stored_description == first_description, (
        f"the rejected duplicate must not overwrite the stored description; expected "
        f"{first_description!r}, got {stored_description!r}"
    )

    # Positive control in the same file: only the DUPLICATE is refused, not the group.
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 2222, "ToPort": 2222,
        "IpRanges": [{"CidrIp": cidr, "Description": "control: a different port"}]}])
    control = _ingress_rule_ids(ec2, gid)
    assert len(control) == 2, (
        f"a rule differing only in port must be accepted, taking the group to two ingress rules; "
        f"got {control!r}"
    )


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; RAISES when the call unexpectedly succeeds.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _groups(ec2, group_ids: list[str]) -> list[dict]:
    out: list[dict] = []
    for page in ec2.get_paginator("describe_security_groups").paginate(GroupIds=group_ids):
        out.extend(page["SecurityGroups"])
    return out


def _ingress_rule_ids(ec2, group_id: str) -> list[str]:
    out: list[str] = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
            Filters=[{"Name": "group-id", "Values": [group_id]}]):
        out.extend(r["SecurityGroupRuleId"] for r in page["SecurityGroupRules"]
                   if not r["IsEgress"])
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
