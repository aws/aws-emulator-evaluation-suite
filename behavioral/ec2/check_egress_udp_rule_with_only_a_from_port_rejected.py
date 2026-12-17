"""egress-udp-rule-with-only-a-from-port-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-udp-rule-with-only-a-from-port-rejected"
GROUP = "security-group-egress"
SERVICES = ["ec2"]

_ALLOWED_DEST = "192.0.2.0/24"
_REFUSED_DEST = "198.51.100.0/24"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _egress_cidrs(ec2, group_id: str) -> set[tuple[str, int, int, str]]:
    """Every egress rule of the group as (protocol, from, to, IPv4 range)."""
    found = set()
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    ):
        for rule in page["SecurityGroupRules"]:
            if rule["IsEgress"] and "CidrIpv4" in rule:
                found.add((rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule["CidrIpv4"]))
    return found


def _udp_permission(cidr: str, from_port: int, to_port: int | None) -> dict:
    perm: dict = {"IpProtocol": "udp", "IpRanges": [{"CidrIp": cidr}], "FromPort": from_port}
    if to_port is not None:
        perm["ToPort"] = to_port
    return perm


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A UDP egress rule needs both ends of its port range: FromPort without ToPort is refused and
    adds no rule, while the same rule with both ends is accepted and listed.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-egudp-")
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.65.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned an id of unexpected shape: {vpc_id!r}"

    group_id = ec2.create_security_group(
        GroupName=label,
        Description="udp half port range",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
    )
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned {group_id!r}"

    # Positive control: a UDP rule with both ends of its range is accepted on this group.
    ec2.authorize_security_group_egress(
        GroupId=group_id, IpPermissions=[_udp_permission(_ALLOWED_DEST, 53, 53)]
    )
    listed = _egress_cidrs(ec2, group_id)
    assert ("udp", 53, 53, _ALLOWED_DEST) in listed, (
        f"the accepted UDP 53 rule to {_ALLOWED_DEST} is not listed; egress rules are {sorted(listed)!r}"
    )

    got = _refusal(
        lambda: ec2.authorize_security_group_egress(
            GroupId=group_id, IpPermissions=[_udp_permission(_REFUSED_DEST, 5000, None)]
        )
    )
    expected = (
        "InvalidParameterValue",
        "Invalid value for portRange. Must specify both from and to ports with TCP/UDP.",
    )
    assert got == expected, f"a UDP rule with only FromPort answered {got!r}, expected {expected!r}"

    after = _egress_cidrs(ec2, group_id)
    stray = sorted(r for r in after if r[3] == _REFUSED_DEST)
    assert stray == [], f"the refused rule left egress rules to {_REFUSED_DEST}: {stray!r}"

    # The legal neighbour: the same rule with ToPort added is accepted.
    ec2.authorize_security_group_egress(
        GroupId=group_id, IpPermissions=[_udp_permission(_REFUSED_DEST, 5000, 5010)]
    )
    final = _egress_cidrs(ec2, group_id)
    assert ("udp", 5000, 5010, _REFUSED_DEST) in final, (
        f"the UDP 5000-5010 rule to {_REFUSED_DEST} is not listed after it was accepted: {sorted(final)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
