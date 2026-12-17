"""authorize-ingress-batch-holding-one-existing-rule-rejected-whole."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-ingress-batch-holding-one-existing-rule-rejected-whole"
GROUP = "security-groups"
SERVICES = ["ec2"]

_DOC_NET = "198.51.100.0/24"
_DOC_NET_2 = "192.0.2.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tcp(port: int, *cidrs: str) -> dict:
    return {
        "IpProtocol": "tcp",
        "FromPort": port,
        "ToPort": port,
        "IpRanges": [{"CidrIp": c} for c in cidrs],
    }


def _ingress(ec2, group_id: str) -> set:
    """(protocol, from, to, cidr) of every ingress rule on the group, all pages."""
    found = set()
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for r in page["SecurityGroupRules"]:
            if not r["IsEgress"]:
                found.add((r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")))
    return found


def _ingress_becomes(ec2, group_id: str, want: set, budget_s: float = 60.0) -> set:
    """Poll the group's ingress rules until they equal want; raise quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _ingress(ec2, group_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ingress rules stayed {seen!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ingress request whose permissions include one rule the group already holds is refused
    as a whole and adds none of its new rules; without that rule it returns Return true and
    one rule id per range, each readable by DescribeSecurityGroupRules.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-sgbatch-")
    marker = [{"Key": "sim2real", "Value": label}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=label,
        Description="sim2real ingress batch",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )

    first = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[_tcp(8443, _DOC_NET)])
    assert first["Return"] is True, f"the first rule answered Return={first.get('Return')!r}"
    held = {("tcp", 8443, 8443, _DOC_NET)}
    _ingress_becomes(ec2, group_id, held)

    got = _refusal(
        lambda: ec2.authorize_security_group_ingress(
            GroupId=group_id, IpPermissions=[_tcp(9443, _DOC_NET), _tcp(8443, _DOC_NET)]
        )
    )
    want = (
        "InvalidPermission.Duplicate",
        f'the specified rule "peer: {_DOC_NET}, TCP, from port: 8443, to port: 8443, ALLOW" '
        "already exists",
    )
    assert got == want, f"a batch repeating a held rule answered {got!r}, expected {want!r}"
    after_refusal = _ingress(ec2, group_id)
    assert after_refusal == held, (
        f"the refused batch changed the group's ingress rules to {after_refusal!r}"
    )

    added = ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[_tcp(9443, _DOC_NET, _DOC_NET_2)]
    )
    assert added["Return"] is True, f"the batch without the held rule answered {added!r}"
    rules = added["SecurityGroupRules"]
    returned = {(r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")) for r in rules}
    expected_new = {("tcp", 9443, 9443, _DOC_NET), ("tcp", 9443, 9443, _DOC_NET_2)}
    assert len(rules) == 2 and returned == expected_new, (
        f"the response listed {len(rules)} rule(s) {returned!r}, expected {expected_new!r}"
    )
    ids = sorted(r["SecurityGroupRuleId"] for r in rules)
    assert len(set(ids)) == 2, f"the two new rules share an id: {len(set(ids))} distinct"

    by_id = ec2.describe_security_group_rules(SecurityGroupRuleIds=ids)["SecurityGroupRules"]
    read = {r["SecurityGroupRuleId"]: (r["GroupId"] == group_id, r["IsEgress"], r.get("CidrIpv4"))
            for r in by_id}
    wanted = {r["SecurityGroupRuleId"]: (True, False, r.get("CidrIpv4")) for r in rules}
    assert read == wanted, f"reading the returned rule ids gave {read!r}, expected {wanted!r}"
    _ingress_becomes(ec2, group_id, held | expected_new)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
