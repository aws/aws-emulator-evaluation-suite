"""create-firewall-rule-group-replayed-creator-request-id-returns-the-same-group."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-firewall-rule-group-replayed-creator-request-id-returns-the-same-group'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']


def _swallow_missing(delete, *codes: str):
    """A teardown calling ``delete()`` that treats only ``codes`` as already gone."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _until(read, accept, budget_s: float, label: str):
    """Re-read every 2 s until ``accept`` holds for the value; raise once ``budget_s`` passes."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f} s")
        time.sleep(2)


def _shaped(ctx, group: dict, label: str) -> None:
    """Assert ``group``'s Id is a rule group id and its Arn names that id in this account."""
    gid, arn = group.get("Id"), group.get("Arn")
    assert isinstance(gid, str) and re.fullmatch(r"rslvr-frg-[0-9a-f]+", gid), (
        f"the {label} create returned rule group id {gid!r}")
    expected = f"arn:aws[a-z-]*:route53resolver:{re.escape(ctx.region)}:{ctx.account}:firewall-rule-group/{gid}"
    assert isinstance(arn, str) and re.fullmatch(expected, arn), (
        f"the {label} create returned an Arn of shape {arn!r}")


def _groups_named(r53r, name: str) -> list[str]:
    ids = []
    for page in r53r.get_paginator("list_firewall_rule_groups").paginate():
        ids.extend(g["Id"] for g in page["FirewallRuleGroups"] if g.get("Name") == name)
    return sorted(ids)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateFirewallRuleGroup with the same CreatorRequestId returns the first group
    and makes no second one; a fresh CreatorRequestId with the same name makes a distinct group.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-behav-frg-idem-")
    token = str(uuid.uuid4())
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    first = r53r.create_firewall_rule_group(CreatorRequestId=token, Name=name, Tags=tagset)
    first = first["FirewallRuleGroup"]
    ctx.on_cleanup(_swallow_missing(
        lambda g=first["Id"]: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))
    _shaped(ctx, first, "first")
    again = r53r.create_firewall_rule_group(CreatorRequestId=token, Name=name, Tags=tagset)
    again = again["FirewallRuleGroup"]
    ctx.on_cleanup(_swallow_missing(
        lambda g=again["Id"]: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))
    _shaped(ctx, again, "again")
    fresh = r53r.create_firewall_rule_group(CreatorRequestId=str(uuid.uuid4()), Name=name, Tags=tagset)
    fresh = fresh["FirewallRuleGroup"]
    ctx.on_cleanup(_swallow_missing(
        lambda g=fresh["Id"]: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))
    _shaped(ctx, fresh, "fresh")
    keys = ("Id", "Arn", "Name", "CreatorRequestId", "CreationTime")
    assert {k: again.get(k) for k in keys} == {k: first.get(k) for k in keys}, (
        f"the replay returned {again!r}, not the first group {first!r}")
    assert fresh["Id"] != first["Id"], "a fresh CreatorRequestId returned the first group's id"
    assert fresh["CreatorRequestId"] != token, f"the fresh group carries {fresh['CreatorRequestId']!r}"

    both = sorted([first["Id"], fresh["Id"]])
    named = _until(lambda: _groups_named(r53r, name), lambda ids: ids == both, 60.0,
                   "groups listed under the shared name")
    assert named == both, (
        f"ListFirewallRuleGroups shows {len(named)} group(s) named {name!r}, expected exactly two")
    read = r53r.get_firewall_rule_group(FirewallRuleGroupId=first["Id"])["FirewallRuleGroup"]
    assert (read["Name"], read["CreatorRequestId"]) == (name, token), (
        f"the first group reads {read!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
