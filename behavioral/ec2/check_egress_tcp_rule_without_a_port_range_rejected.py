"""egress-tcp-rule-without-a-port-range-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-tcp-rule-without-a-port-range-rejected"
GROUP = "security-group-egress"
SERVICES = ["ec2"]

_ALLOWED_DEST = "198.51.100.0/24"
_REFUSED_DEST = "203.0.113.0/24"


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


def _tcp_permission(cidr: str, port: int | None) -> dict:
    perm: dict = {"IpProtocol": "tcp", "IpRanges": [{"CidrIp": cidr}]}
    if port is not None:
        perm["FromPort"] = port
        perm["ToPort"] = port
    return perm


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A TCP egress rule must name a port or port range: one without is refused and adds no rule,
    while the same destination with a port is accepted and listed.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-egport-")
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned an id of unexpected shape: {vpc_id!r}"

    group_id = ec2.create_security_group(
        GroupName=label,
        Description="egress port range rule",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
    )
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned {group_id!r}"

    # Positive control: a TCP rule with a port is accepted on this group.
    ec2.authorize_security_group_egress(
        GroupId=group_id, IpPermissions=[_tcp_permission(_ALLOWED_DEST, 443)]
    )
    listed = _egress_cidrs(ec2, group_id)
    assert ("tcp", 443, 443, _ALLOWED_DEST) in listed, (
        f"the accepted TCP 443 rule to {_ALLOWED_DEST} is not listed; egress rules are {sorted(listed)!r}"
    )

    got = _refusal(
        lambda: ec2.authorize_security_group_egress(
            GroupId=group_id, IpPermissions=[_tcp_permission(_REFUSED_DEST, None)]
        )
    )
    expected = (
        "InvalidParameterValue",
        "Invalid value for portRange. Must specify both from and to ports with TCP/UDP.",
    )
    assert got == expected, f"a TCP egress rule with no port range answered {got!r}, expected {expected!r}"

    after = _egress_cidrs(ec2, group_id)
    stray = sorted(r for r in after if r[3] == _REFUSED_DEST)
    assert stray == [], f"the refused rule left egress rules to {_REFUSED_DEST}: {stray!r}"

    # The legal neighbour: the identical rule with a port is accepted.
    ec2.authorize_security_group_egress(
        GroupId=group_id, IpPermissions=[_tcp_permission(_REFUSED_DEST, 8443)]
    )
    final = _egress_cidrs(ec2, group_id)
    assert ("tcp", 8443, 8443, _REFUSED_DEST) in final, (
        f"the TCP 8443 rule to {_REFUSED_DEST} is not listed after it was accepted: {sorted(final)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
