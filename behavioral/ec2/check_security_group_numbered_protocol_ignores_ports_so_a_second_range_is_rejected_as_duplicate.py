"""security-group-numbered-protocol-ignores-ports-so-a-second-range-is-rejected-as-duplicate."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-numbered-protocol-ignores-ports-so-a-second-range-is-rejected-as-duplicate"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_SOURCE = "198.51.100.0/24"
_GRE = "47"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _ec2_id(value, prefix):
    """Assert ``value`` is an EC2 id of the form <prefix>-<8 to 17 lowercase hex>."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id of 8 to 17 hex digits, got {value!r}"
    )


def _labels(name):
    return [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]


def _perm(protocol, low, high):
    return [{"IpProtocol": protocol, "FromPort": low, "ToPort": high, "IpRanges": [{"CidrIp": _SOURCE}]}]


def _ingress(ec2, group_id):
    """Sorted (protocol, from, to, cidr) of the group's ingress rules, read through DescribeSecurityGroupRules."""
    rows = []
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for r in page["SecurityGroupRules"]:
            if not r["IsEgress"]:
                rows.append((r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")))
    return sorted(rows)


def _settled(ec2, group_id, want, budget_s=60.0):
    """Poll the group's ingress until it equals ``want``; raises with the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _ingress(ec2, group_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ingress never settled on {want!r}; last read {seen!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A numbered protocol other than TCP, UDP or ICMP drops its ports, so a second GRE range from the
    same source is InvalidPermission.Duplicate and a revoke naming a third range removes the rule.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.217.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _labels(ctx.unique_name("sim2real-gre-"))}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _ec2_id(vpc_id, "vpc")
    name = ctx.unique_name("sim2real-gre-")
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real numbered protocol ports", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _labels(name)}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    _ec2_id(group_id, "sg")

    # Control: TCP keeps its ports, so two ranges from one source are two distinct rules.
    for low, high in ((8080, 8090), (22, 22)):
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_perm("tcp", low, high))
    tcp_rows = [("tcp", 22, 22, _SOURCE), ("tcp", 8080, 8090, _SOURCE)]
    _settled(ec2, group_id, tcp_rows)

    granted = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_perm(_GRE, 8080, 8090))
    echoed = [(r["IpProtocol"], r["FromPort"], r["ToPort"]) for r in granted["SecurityGroupRules"]]
    assert echoed == [(_GRE, -1, -1)], f"GRE with ports 8080-8090 must be stored as all ports, got {echoed!r}"
    with_gre = sorted(tcp_rows + [(_GRE, -1, -1, _SOURCE)])
    _settled(ec2, group_id, with_gre)

    got = _refusal(lambda: ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_perm(_GRE, 22, 22)))
    want = ("InvalidPermission.Duplicate", f'the specified rule "peer: {_SOURCE}, protocol: {_GRE}, ALLOW" already exists')
    assert got == want, f"a second GRE range from the same source must be refused {want!r}, got {got!r}"
    after_refusal = _ingress(ec2, group_id)
    assert after_refusal == with_gre, f"the refused authorize must add no rule, ingress is {after_refusal!r}"

    revoked = ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=_perm(_GRE, 443, 443))
    assert revoked["Return"] is True and not revoked.get("UnknownIpPermissions"), (
        f"revoking GRE by an unrelated port range must match the stored rule, got {revoked!r}"
    )
    _settled(ec2, group_id, tcp_rows)

    readded = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=_perm(_GRE, 22, 22))
    echoed = [(r["IpProtocol"], r["FromPort"], r["ToPort"]) for r in readded["SecurityGroupRules"]]
    assert echoed == [(_GRE, -1, -1)], f"the GRE rule refused as a duplicate must now be accepted, got {echoed!r}"
    _settled(ec2, group_id, with_gre)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
