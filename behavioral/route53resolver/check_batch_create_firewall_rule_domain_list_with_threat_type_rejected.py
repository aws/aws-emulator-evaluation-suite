"""batch-create-firewall-rule-domain-list-with-threat-type-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-create-firewall-rule-domain-list-with-threat-type-rejected'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_LISTED = "blocked.example.com"


def _assert_id(value, prefix: str, what: str) -> None:
    """A Resolver id is its type prefix then lowercase hex, at most 64 characters in all."""
    assert isinstance(value, str) and len(value) <= 64 and re.fullmatch(
        re.escape(prefix) + r"[0-9a-f]+", value), f"{what} has the form {value!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, ceiling: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - margin))


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, at most 2 s apart; raises quoting the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _group_rules(rsv, group_id: str) -> list[dict]:
    rules: list[dict] = []
    for page in rsv.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        rules.extend(page["FirewallRules"])
    return rules


def _empty_group(ctx, rsv, group_id: str) -> None:
    """Delete every rule the group holds, whichever way each is keyed, until none lists."""
    for rule in _group_rules(rsv, group_id):
        key = ({"FirewallThreatProtectionId": rule["FirewallThreatProtectionId"]}
               if rule.get("FirewallThreatProtectionId")
               else {"FirewallDomainListId": rule["FirewallDomainListId"]})
        try:
            rsv.delete_firewall_rule(FirewallRuleGroupId=group_id, **key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _until(lambda: _group_rules(rsv, group_id), lambda rules: rules == [],
           _cap(ctx, 120, 5.0), "rule group emptied")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchCreateFirewallRule refuses an entry that names a domain list together with a
    DnsThreatProtection or FirewallRuleType threat type, while the request's domain-list-only
    entry is created and is the only rule the group lists.
    """
    rsv = ctx.client("route53resolver")

    list_id = rsv.create_firewall_domain_list(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-r53r-excl-fdl-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]["Id"]
    _assert_id(list_id, "rslvr-fdl-", "the domain list id")
    ctx.on_cleanup(_teardown(
        lambda d=list_id: rsv.delete_firewall_domain_list(FirewallDomainListId=d),
        "ResourceNotFoundException"))
    rsv.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=[_LISTED])

    group_id = rsv.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-r53r-excl-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    _assert_id(group_id, "rslvr-frg-", "the rule group id")
    ctx.on_cleanup(_teardown(
        lambda g=group_id: rsv.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))
    # Registered before the request: an entry wrongly accepted is still removed.
    ctx.on_cleanup(lambda g=group_id: _empty_group(ctx, rsv, g))

    legal = ctx.unique_name("sim2real-r53r-excl-ok-")
    with_flat = ctx.unique_name("sim2real-r53r-excl-flat-")
    with_union = ctx.unique_name("sim2real-r53r-excl-union-")
    answer = rsv.batch_create_firewall_rule(CreateFirewallRuleEntries=[
        {"CreatorRequestId": str(uuid.uuid4()), "FirewallRuleGroupId": group_id,
         "Name": legal, "Priority": 100, "Action": "ALERT",
         "FirewallDomainListId": list_id},
        {"CreatorRequestId": str(uuid.uuid4()), "FirewallRuleGroupId": group_id,
         "Name": with_flat, "Priority": 200, "Action": "ALERT",
         "FirewallDomainListId": list_id,
         "DnsThreatProtection": "DGA", "ConfidenceThreshold": "HIGH"},
        {"CreatorRequestId": str(uuid.uuid4()), "FirewallRuleGroupId": group_id,
         "Name": with_union, "Priority": 300, "Action": "ALERT",
         "FirewallDomainListId": list_id,
         "FirewallRuleType": {"DnsThreatProtection": {"Value": "DNS_TUNNELING",
                                                      "ConfidenceThreshold": "HIGH"}}},
    ])

    created = sorted(r.get("Name", "") for r in answer.get("CreatedFirewallRules", []))
    assert created == [legal], f"the request created {created!r}"
    refusals = sorted((e.get("FirewallRule", {}).get("Name", ""), e.get("Code"), e.get("Message"))
                      for e in answer.get("CreateErrors", []))
    assert refusals == sorted([
        (with_flat, "ValidationException", "[RSLVR-02045] Firewall DomainListId is mutually exclusive with"
         " (DnsThreatProtection and ConfidenceThreshold)"),
        (with_union, "ValidationException", "[RSLVR-02601] FirewallRuleType is mutually exclusive with FirewallDomainListId."),
    ]), f"the request refused {refusals!r}"

    rows = _until(lambda: [(r.get("Name"), r.get("FirewallDomainListId"), r.get("Action"))
                           for r in _group_rules(rsv, group_id)],
                  lambda got: len(got) > 0, _cap(ctx, 120), "the group listing a rule")
    assert rows == [(legal, list_id, "ALERT")], f"the rule group lists {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
