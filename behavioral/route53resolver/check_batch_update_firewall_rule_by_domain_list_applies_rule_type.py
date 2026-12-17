"""batch-update-firewall-rule-by-domain-list-applies-rule-type."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-firewall-rule-by-domain-list-applies-rule-type"
GROUP = "firewall-rule-batch"
SERVICES = ["route53resolver"]

_TAGS = [{"Key": "sim2real", "Value": "batch-update-rule-type"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _the_rule(r53, group_id: str, list_id: str) -> dict:
    """The one rule of ``group_id`` that ListFirewallRules reports on ``list_id``."""
    rules = [
        r
        for page in r53.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id)
        for r in page["FirewallRules"]
        if r.get("FirewallDomainListId") == list_id
    ]
    assert len(rules) == 1, f"expected one rule on the domain list, ListFirewallRules gave {rules!r}"
    return rules[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A batch update entry that names its rule by domain list and sets a DnsThreatProtection
    FirewallRuleType is applied: the rule keeps its domain list and name and reads back with
    the new rule type, threshold and action.
    """
    r53 = ctx.client("route53resolver")

    group_id = r53.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-bufr-g-"),
        Name=ctx.unique_name("sim2real-bufr-grp-"),
        Tags=_TAGS,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda g=group_id: r53.delete_firewall_rule_group(FirewallRuleGroupId=g),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"

    list_id = r53.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-bufr-d-"),
        Name=ctx.unique_name("sim2real-bufr-fdl-"),
        Tags=_TAGS,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda d=list_id: r53.delete_firewall_domain_list(FirewallDomainListId=d),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id {list_id!r}"

    rule_name = ctx.unique_name("sim2real-bufr-rule-")
    r53.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-bufr-r-"),
        FirewallRuleGroupId=group_id,
        FirewallDomainListId=list_id,
        Priority=110,
        Action="ALLOW",
        Name=rule_name,
    )
    ctx.on_cleanup(
        _teardown(lambda g=group_id, d=list_id: r53.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallDomainListId=d), "ResourceNotFoundException")
    )
    before = _the_rule(r53, group_id, list_id)
    assert before["Action"] == "ALLOW", f"new rule action {before['Action']!r}, expected 'ALLOW'"
    assert "FirewallRuleType" not in before, (
        f"a domain-list rule already carries a rule type: {before.get('FirewallRuleType')!r}"
    )

    rule_type = {"DnsThreatProtection": {"Value": "DGA", "ConfidenceThreshold": "HIGH"}}
    resp = r53.batch_update_firewall_rule(UpdateFirewallRuleEntries=[{
        "FirewallRuleGroupId": group_id,
        "FirewallDomainListId": list_id,
        "Action": "ALERT",
        "FirewallRuleType": rule_type,
    }])
    assert resp.get("UpdateErrors", []) == [], f"the entry reported errors {resp['UpdateErrors']!r}"
    updated = resp["UpdatedFirewallRules"]
    assert len(updated) == 1, f"expected one updated rule, got {updated!r}"
    assert updated[0]["FirewallRuleType"] == rule_type, (
        f"updated rule answered rule type {updated[0].get('FirewallRuleType')!r}"
    )

    after = _the_rule(r53, group_id, list_id)
    seen = {k: after.get(k) for k in (
        "Name", "Priority", "Action", "DnsThreatProtection", "ConfidenceThreshold",
        "FirewallRuleType")}
    want = {
        "Name": rule_name, "Priority": 110, "Action": "ALERT", "DnsThreatProtection": "DGA",
        "ConfidenceThreshold": "HIGH", "FirewallRuleType": rule_type,
    }
    assert seen == want, f"ListFirewallRules reads the rule as {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
