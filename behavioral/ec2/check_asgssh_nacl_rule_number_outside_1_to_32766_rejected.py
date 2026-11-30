"""asgssh-nacl-rule-number-outside-1-to-32766-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-nacl-rule-number-outside-1-to-32766-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Rule numbers 0 and 32767 are refused on create with an exact InvalidParameterValue message,
    and the implicit `*` rule at 32767 cannot be deleted either; neither refusal changes the entries.
    """
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    acl_id = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl_id)
    baseline = sorted((e["RuleNumber"], e["Egress"]) for e in _acl_entries(ec2, acl_id))

    for number in (0, 32767):
        code, message = _error(lambda n=number: ec2.create_network_acl_entry(
            NetworkAclId=acl_id, RuleNumber=n, Protocol="6", RuleAction="allow", Egress=False,
            CidrBlock="0.0.0.0/0", PortRange={"From": 80, "To": 80}))
        assert (code, message) == (
            "InvalidParameterValue",
            f"Value ({number}) for parameter ruleNumber is invalid. Rulenumber must be in range 1..32766"
        ), f"rule number {number} is outside 1..32766 and must be refused; got {(code, message)!r}"
    code, message = _error(lambda: ec2.delete_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=32767, Egress=False))
    assert (code, message) == (
        "InvalidParameterValue",
        "Value (32767) for parameter ruleNumber is invalid. Rulenumber must be in range 1..32766"
    ), f"the implicit ingress `*` rule (32767) must not be deletable; got {(code, message)!r}"
    after = sorted((e["RuleNumber"], e["Egress"]) for e in _acl_entries(ec2, acl_id))
    assert after == baseline, f"refused calls must not change the entries: {baseline!r} -> {after!r}"

    # Positive control: the top of the legal range is accepted and lands beside the `*` rule.
    ec2.create_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=32766, Protocol="6", RuleAction="allow", Egress=False,
        CidrBlock="0.0.0.0/0", PortRange={"From": 80, "To": 80})
    top = sorted(e["RuleNumber"] for e in _acl_entries(ec2, acl_id) if not e["Egress"])
    assert top == [50, 100, 32766, 32767], f"ingress rule numbers after the control: {top!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining; raise otherwise.

    A NotFound counts as done. Anything else, or a dependency that never drains by the deadline,
    raises so the runner records the leak rather than losing it silently.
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
