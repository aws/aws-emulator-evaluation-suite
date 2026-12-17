"""egress-host-bits-cidr-is-canonicalised-and-its-canonical-repeat-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-host-bits-cidr-is-canonicalised-and-its-canonical-repeat-rejected"
GROUP = "security-groups"
SERVICES = ["ec2"]

_TAG = [{"Key": "sim2real", "Value": "sg-egress-canonical"}]
_HOST_BITS = "198.51.100.77/24"
_CANONICAL = "198.51.100.0/24"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC, waiting out a group delete that has not settled yet (bounded backoff)."""
    delay = 1.0
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _tcp(port: int, cidr: str) -> list[dict]:
    return [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}]


def _doc_range_egress(ec2, group_id: str) -> list[tuple]:
    """(protocol, from, to, CidrIpv4) of every egress rule of the group in the documentation range."""
    rules = []
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for r in page["SecurityGroupRules"]:
            if r["IsEgress"] and r.get("CidrIpv4", "").startswith("198.51.100."):
                rules.append((r["IpProtocol"], r["FromPort"], r["ToPort"], r["CidrIpv4"]))
    return sorted(rules)


def _settles_to(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; raise naming the last value when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An egress range with host bits set is stored and echoed as its canonical CidrIpv4, so
    authorizing the canonical form of the same rule afterwards is refused as a duplicate.
    """
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_vpc(ec2, vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sgcan-"),
        Description="sim2real group for egress CIDR canonical form",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )

    added = ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=_tcp(443, _HOST_BITS))
    assert added.get("Return") is True, f"the first egress authorize must return true, got {added!r}"
    echoed = added["SecurityGroupRules"]
    assert [(r["IsEgress"], r["CidrIpv4"]) for r in echoed] == [(True, _CANONICAL)], (
        f"the authorize response must echo one egress rule with CidrIpv4 {_CANONICAL!r}, "
        f"got {[(r.get('IsEgress'), r.get('CidrIpv4')) for r in echoed]!r}"
    )

    _settles_to(lambda: _doc_range_egress(ec2, group_id), [("tcp", 443, 443, _CANONICAL)],
                "DescribeSecurityGroupRules must hold the canonical rule only")

    got_code, got_msg = _refusal(
        lambda: ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=_tcp(443, _CANONICAL))
    )
    assert (got_code, got_msg) == (
        "InvalidPermission.Duplicate",
        f'the specified rule "peer: {_CANONICAL}, TCP, from port: 443, to port: 443, ALLOW" '
        "already exists",
    ), f"authorizing the canonical form of the stored rule answered {(got_code, got_msg)!r}"
    assert _doc_range_egress(ec2, group_id) == [("tcp", 443, 443, _CANONICAL)], (
        f"the refused repeat must add no rule, got {_doc_range_egress(ec2, group_id)!r}"
    )

    neighbour = ec2.authorize_security_group_egress(
        GroupId=group_id, IpPermissions=_tcp(8443, _CANONICAL)
    )
    assert neighbour.get("Return") is True, (
        f"the same range on another port must be accepted, got {neighbour!r}"
    )
    _settles_to(lambda: _doc_range_egress(ec2, group_id),
                [("tcp", 443, 443, _CANONICAL), ("tcp", 8443, 8443, _CANONICAL)],
                "the group must hold the two distinct egress rules")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
