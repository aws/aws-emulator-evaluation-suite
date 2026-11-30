"""revoke-ingress-for-a-cidr-never-authorized-rejected-not-found."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "revoke-ingress-for-a-cidr-never-authorized-rejected-not-found"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Revoking an ingress rule whose CIDR was never authorized is rejected InvalidPermission.NotFound
    with the real rule left untouched; revoking by a nonexistent rule id fails under the different
    code InvalidSecurityGroupRuleId.NotFound; revoking the rule that is there succeeds and reports its id."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=vpc))

    real = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": "10.0.0.0/16", "Description": "Allow SSH from VPC CIDR"}]}
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-revoke-"),
        Description="sim2real reference-architectures revoke boundary", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=gid))

    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[real])
    before = _ingress(ec2, gid)
    assert len(before) == 1, f"setup should leave exactly one ingress rule, got {before!r}"

    # Break exactly one thing: same protocol and ports, a cidr that was never authorized.
    err = _error(lambda: ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "192.168.0.0/16"}]}]))
    assert err["Code"] == "InvalidPermission.NotFound", (
        f"revoking a rule that does not exist in the group is rejected InvalidPermission.NotFound; "
        f"got {err['Code']!r}"
    )
    assert err.get("Message") == "The specified rule does not exist in this security group.", (
        f"unexpected message for the never-authorized-cidr revoke: {err.get('Message')!r}"
    )

    # The effect is ABSENT: the real rule is still there, field for field.
    after = _ingress(ec2, gid)
    assert after == before, (
        f"the rejected revoke must not touch the real rule; it was {before!r} and is now {after!r}"
    )

    # A second, DIFFERENT way of naming a rule that is not there fails under its own code — so the
    # rejection is about the identifier, not a blanket "revoke of anything unknown".
    by_id_err = _error(lambda: ec2.revoke_security_group_ingress(
        GroupId=gid, SecurityGroupRuleIds=["sgr-00000000000000000"]))
    assert by_id_err["Code"] == "InvalidSecurityGroupRuleId.NotFound", (
        f"revoking by a rule id that does not exist is rejected "
        f"InvalidSecurityGroupRuleId.NotFound, not the permission-shaped code; got {by_id_err['Code']!r}"
    )
    assert by_id_err.get("Message") == (
        "The security group rule ID 'sgr-00000000000000000' does not exist"
    ), f"unexpected message for the nonexistent-rule-id revoke: {by_id_err.get('Message')!r}"
    assert _ingress(ec2, gid) == before, (
        f"the rejected rule-id revoke must also leave the rule set unchanged; got "
        f"{_ingress(ec2, gid)!r}"
    )

    # Positive control in the same file: revoking the rule that IS there works, reports the rule it
    # removed, and empties the group.
    revoked = ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=[real])
    assert revoked["Return"] is True, (
        f"revoking the authorized rule must succeed; the response was {revoked!r}"
    )
    assert revoked.get("UnknownIpPermissions", []) == [], (
        f"a fully matched revoke reports no unknown permissions; got "
        f"{revoked.get('UnknownIpPermissions')!r}"
    )
    removed = [r["SecurityGroupRuleId"] for r in revoked.get("RevokedSecurityGroupRules") or []]
    assert removed == [before[0][0]], (
        f"the response must name the rule id it removed ({before[0][0]!r}); got {removed!r}"
    )
    assert _ingress(ec2, gid) == [], (
        f"after revoking its only rule the group has no ingress; got {_ingress(ec2, gid)!r}"
    )


def _error(fn) -> dict:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


def _ingress(ec2, group_id: str) -> list[tuple]:
    """The group's ingress rules as comparable tuples, paginated."""
    out: list[tuple] = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
            Filters=[{"Name": "group-id", "Values": [group_id]}]):
        out.extend((r["SecurityGroupRuleId"], r["IpProtocol"], r["FromPort"], r["ToPort"],
                    r.get("CidrIpv4"), r.get("Description"))
                   for r in page["SecurityGroupRules"] if not r["IsEgress"])
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
