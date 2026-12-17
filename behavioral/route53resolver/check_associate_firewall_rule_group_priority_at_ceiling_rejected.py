"""associate-firewall-rule-group-priority-at-ceiling-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'associate-firewall-rule-group-priority-at-ceiling-rejected'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

# 9900 is the reserved top of the priority range.
_RESERVED = 9900


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _strip_trace(message: str) -> str:
    """Drop the quoted per-request trace id Route 53 Resolver appends to a refusal."""
    body, marker, trace = message.rpartition(' Trace Id: "')
    assert marker and trace.endswith('"') and len(trace) > 1, f"no trace id suffix in {message!r}"
    return body


def _ignoring_missing(undo, *gone_codes: str):
    """A teardown that treats only the given not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _limit(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 90.0))


def _wait_for(read, ok, limit_s: float, label: str):
    """Read until ``ok(value)``, backing off from 1 s to 15 s, and raise once ``limit_s`` passes."""
    deadline = time.monotonic() + limit_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not seen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _association_state(r53r, assoc_id: str):
    try:
        return r53r.get_firewall_rule_group_association(
            FirewallRuleGroupAssociationId=assoc_id)["FirewallRuleGroupAssociation"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _disassociate_and_wait(r53r, assoc_id: str) -> None:
    """Disassociate once the association settles, then wait until it is gone."""
    _wait_for(lambda: _association_state(r53r, assoc_id), lambda s: s in ("COMPLETE", "GONE"),
              240, "association settled before disassociation")
    try:
        r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _association_state(r53r, assoc_id), lambda s: s == "GONE",
              240, "association removed")


def _associated_names(r53r, vpc_id: str) -> list[str]:
    names: list[str] = []
    for page in r53r.get_paginator("list_firewall_rule_group_associations").paginate(VpcId=vpc_id):
        names.extend(a["Name"] for a in page["FirewallRuleGroupAssociations"])
    return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule group association at Priority 9900 is refused as reserved and nothing is associated,
    while the identical request one below it associates and settles at that priority.
    """
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-frga-ceil-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_ignoring_missing(lambda v=vpc_id: ec2.delete_vpc(VpcId=v),
                                     "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"vpc id {vpc_id!r}"

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-frga-ceil-grp-"),
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_ignoring_missing(
        lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"

    assoc_name = ctx.unique_name("sim2real-frga-ceil-")

    def associate(priority: int):
        return r53r.associate_firewall_rule_group(
            CreatorRequestId=str(uuid.uuid4()),
            FirewallRuleGroupId=group_id,
            VpcId=vpc_id,
            Priority=priority,
            Name=assoc_name,
            Tags=tag,
        )

    code, message = _refused(lambda: associate(_RESERVED))
    assert (code, _strip_trace(message)) == (
        "ValidationException",
        '[RSLVR-02017] The priority value you provided is reserved. Provide a number between '
        '"100" and "9900".',
    ), f"Priority {_RESERVED} refused with {code!r}: {message!r}"
    assert _associated_names(r53r, vpc_id) == [], "the refused request left an association behind"

    assoc = associate(_RESERVED - 1)["FirewallRuleGroupAssociation"]
    assoc_id = assoc["Id"]
    ctx.on_cleanup(lambda a=assoc_id: _disassociate_and_wait(r53r, a))
    assert re.fullmatch(r"rslvr-frgassoc-[0-9a-f]+", assoc_id), f"association id {assoc_id!r}"

    _wait_for(lambda: _association_state(r53r, assoc_id), lambda s: s == "COMPLETE",
              _limit(ctx, 240), "association COMPLETE")
    settled = r53r.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=assoc_id)["FirewallRuleGroupAssociation"]
    assert settled["Priority"] == _RESERVED - 1, f"association priority read back {settled['Priority']!r}"
    assert (settled["VpcId"], settled["FirewallRuleGroupId"]) == (vpc_id, group_id), (
        f"association binds {settled['VpcId']!r} and {settled['FirewallRuleGroupId']!r}"
    )
    listed = _associated_names(r53r, vpc_id)
    assert listed == [assoc_name], f"the VPC lists associations {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
