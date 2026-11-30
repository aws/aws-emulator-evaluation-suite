"""asgssh-nacl-duplicate-ingress-rule-number-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-nacl-duplicate-ingress-rule-number-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second ingress entry at an occupied rule number is refused, with the deny rule surviving.

    Rule numbers are namespaced per DIRECTION: the same number on egress is a different slot and
    is accepted, which is the positive control.
    """
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    acl_id = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl_id)

    code, message = _error_pair(lambda: ec2.create_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=50, Protocol="6", RuleAction="allow", Egress=False,
        CidrBlock="0.0.0.0/0", PortRange={"From": 22, "To": 22}))
    assert code == "NetworkAclEntryAlreadyExists", (
        f"re-creating ingress rule 50 must be refused as a duplicate; got {code!r}")
    expected_message = "The network acl entry identified by 50 already exists."
    assert message == expected_message, (
        f"expected message {expected_message!r}, got {message!r}")
    rule50 = [(e["RuleAction"], e["Protocol"], e.get("PortRange"))
              for e in _acl_entries(ec2, acl_id) if e["RuleNumber"] == 50 and not e["Egress"]]
    assert rule50 == [("deny", "6", {"From": 22, "To": 22})], (
        f"the refused create must leave ingress rule 50 denying tcp/22; it reads {rule50!r}")

    # Positive control: the same number on EGRESS is a different slot and is accepted.
    ec2.create_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=50, Protocol="6", RuleAction="allow", Egress=True,
        CidrBlock="0.0.0.0/0", PortRange={"From": 22, "To": 22})
    fifty = sorted((e["Egress"], e["RuleAction"]) for e in _acl_entries(ec2, acl_id)
                   if e["RuleNumber"] == 50)
    assert fifty == [(False, "deny"), (True, "allow")], (
        f"rule 50 should now exist once per direction; got {fifty!r}")


def _error_pair(fn) -> tuple[str, str | None]:
    """The AWS (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises, so the
    runner records the failure in cleanup_detail.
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                                     f"network acl {acl_id}"))
    return acl_id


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
