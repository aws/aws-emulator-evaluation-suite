"""asgssh-nacl-entries-round-trip-deny-22-before-allow-all."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-nacl-entries-round-trip-deny-22-before-allow-all"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A fresh network ACL holds exactly its two implicit deny-all rules; three entries added
    after land beside them unmerged, the tcp/22 deny keeps its port range while an all-traffic
    rule omits it, and DescribeNetworkAcls lists egress before ingress, ascending by RuleNumber."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    created = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = created["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                                     f"network acl {acl_id}"))

    start = sorted((e["RuleNumber"], e["Egress"], e["Protocol"], e["RuleAction"], e["CidrBlock"])
                   for e in created["NetworkAcl"]["Entries"])
    assert start == [(32767, False, "-1", "deny", "0.0.0.0/0"),
                     (32767, True, "-1", "deny", "0.0.0.0/0")], (
        f"a new ACL starts with exactly the implicit ingress+egress `*` deny rules; got {start!r}")
    assert created["NetworkAcl"]["IsDefault"] is False, (
        f"a created ACL is never the VPC default; IsDefault={created['NetworkAcl']['IsDefault']!r}")
    assert created["NetworkAcl"]["Associations"] == [], (
        f"a new ACL has no subnet yet; Associations={created['NetworkAcl']['Associations']!r}")

    _ssh_fault_entries(ec2, acl_id)

    entries = _acl_entries(ec2, acl_id)
    got = sorted((e["RuleNumber"], e["Egress"], e["Protocol"], e["RuleAction"], e["CidrBlock"])
                 for e in entries)
    assert got == [(50, False, "6", "deny", "0.0.0.0/0"),
                   (100, False, "-1", "allow", "0.0.0.0/0"),
                   (100, True, "-1", "allow", "0.0.0.0/0"),
                   (32767, False, "-1", "deny", "0.0.0.0/0"),
                   (32767, True, "-1", "deny", "0.0.0.0/0")], (
        f"the ACL should hold the three declared entries plus the two implicit ones; got {got!r}")
    deny = [e for e in entries if e["RuleNumber"] == 50]
    assert len(deny) == 1 and deny[0].get("PortRange") == {"From": 22, "To": 22}, (
        f"rule 50 must keep its tcp 22-22 range; got {deny!r}")
    ranged = sorted((e["RuleNumber"], e["Egress"]) for e in entries if "PortRange" in e)
    assert ranged == [(50, False)], (
        f"only the tcp rule carries a PortRange; an all-traffic rule must OMIT it, got ranges on "
        f"{ranged!r}")

    order = [(e["RuleNumber"], e["Egress"]) for e in entries]
    expected_order = sorted(order, key=lambda re: (not re[1], re[0]))
    assert order == expected_order, (
        f"DescribeNetworkAcls must return the egress group before the ingress group, each "
        f"ascending by RuleNumber, not insertion order; got {order!r}")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done; anything else, or a dependency that never drains, raises so the
    runner's cleanup_detail records it rather than passing while leaking.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise AssertionError(f"{what}: {code}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _ssh_fault_entries(ec2, acl_id: str, deny_rule: int = 50) -> None:
    """The scenario's NACL: deny inbound tcp/22 at `deny_rule`, allow all at 100, allow all out."""
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=deny_rule, Protocol="6",
                                 RuleAction="deny", Egress=False, CidrBlock="0.0.0.0/0",
                                 PortRange={"From": 22, "To": 22})
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=False, CidrBlock="0.0.0.0/0")
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=True, CidrBlock="0.0.0.0/0")


def _acl_entries(ec2, acl_id: str) -> list[dict]:
    return ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]["Entries"]

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
