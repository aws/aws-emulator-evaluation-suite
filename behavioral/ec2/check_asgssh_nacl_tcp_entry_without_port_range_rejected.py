"""asgssh-nacl-tcp-entry-without-port-range-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-nacl-tcp-entry-without-port-range-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tcp (protocol 6) ACL entry with no PortRange is refused by exact message, nothing is
    stored, and the identical call with a range succeeds at the same rule number."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    acl_id = _nacl(ctx, ec2, vpc)

    error = _client_error(lambda: ec2.create_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=50, Protocol="6", RuleAction="deny", Egress=False,
        CidrBlock="0.0.0.0/0"))
    got = (error.get("Code"), error.get("Message"))
    assert got == ("MissingParameter", "The request must contain the parameter portRange.from"), (
        f"a tcp entry with no PortRange must be refused as a missing parameter; got {got!r}")
    stored = [e for e in _acl_entries(ec2, acl_id) if e["RuleNumber"] == 50]
    assert stored == [], f"the refused entry must not be stored; found {stored!r}"

    # Positive control: the identical entry with its range is accepted at the same number.
    ec2.create_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=50, Protocol="6", RuleAction="deny", Egress=False,
        CidrBlock="0.0.0.0/0", PortRange={"From": 22, "To": 22})
    stored = [(e["RuleAction"], e.get("PortRange")) for e in _acl_entries(ec2, acl_id)
              if e["RuleNumber"] == 50]
    assert stored == [("deny", {"From": 22, "To": 22})], f"the control entry reads {stored!r}"


def _client_error(fn) -> dict:
    """The AWS error dict fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *, timeout_s: float = 180.0) -> None:
    """One delete for on_cleanup: retry a dependency still draining; raise on anything else.

    A NotFound counts as done. The runner records a raised exception as this check's
    cleanup_detail without changing the verdict.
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
                raise
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id)))
    return acl_id


def _acl_entries(ec2, acl_id: str) -> list[dict]:
    return ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]["Entries"]

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
