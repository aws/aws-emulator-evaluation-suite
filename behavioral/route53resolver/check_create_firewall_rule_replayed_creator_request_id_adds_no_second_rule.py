"""create-firewall-rule-replayed-creator-request-id-adds-no-second-rule."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-firewall-rule-replayed-creator-request-id-adds-no-second-rule"
GROUP = "firewall-rule"
SERVICES = ["route53resolver"]

_MARK = [{"Key": "sim2real", "Value": "firewall-rule-idempotency"}]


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


def _rules_in(r53, group_id: str) -> list:
    """Every rule of ``group_id``, across pages."""
    rules = []
    for page in r53.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        rules.extend(page["FirewallRules"])
    return rules


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateFirewallRule replayed with the same CreatorRequestId and parameters answers with the
    first call's rule and leaves the group holding one rule, so a retried create is safe.
    """
    r53 = ctx.client("route53resolver")

    group = r53.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-idem-grp-"),
        Name=ctx.unique_name("sim2real-idem-grp-"),
        Tags=_MARK,
    )["FirewallRuleGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(_teardown(
        lambda g=group_id: r53.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id has shape {group_id!r}"

    domains = r53.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-idem-fdl-"),
        Name=ctx.unique_name("sim2real-idem-fdl-"),
        Tags=_MARK,
    )["FirewallDomainList"]
    list_id = domains["Id"]
    ctx.on_cleanup(_teardown(
        lambda d=list_id: r53.delete_firewall_domain_list(FirewallDomainListId=d),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id has shape {list_id!r}"

    token = ctx.unique_name("sim2real-idem-rule-")
    rule_name = ctx.unique_name("sim2real-idem-rule-")
    request = dict(
        CreatorRequestId=token,
        FirewallRuleGroupId=group_id,
        FirewallDomainListId=list_id,
        Priority=100,
        Action="BLOCK",
        BlockResponse="NODATA",
        Name=rule_name,
    )
    first = r53.create_firewall_rule(**request)["FirewallRule"]
    ctx.on_cleanup(_teardown(
        lambda g=group_id, d=list_id: r53.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallDomainListId=d
        ),
        "ResourceNotFoundException",
    ))
    assert first["CreatorRequestId"] == token, (
        f"the first create echoed CreatorRequestId {first['CreatorRequestId']!r}, sent {token!r}"
    )

    second = r53.create_firewall_rule(**request)["FirewallRule"]
    for field in ("CreatorRequestId", "Name", "Priority", "Action", "BlockResponse",
                  "FirewallRuleGroupId", "FirewallDomainListId", "CreationTime"):
        assert second.get(field) == first.get(field), (
            f"the replayed create answered {field}={second.get(field)!r}, "
            f"the first create {first.get(field)!r}"
        )

    rules = _rules_in(r53, group_id)
    assert len(rules) == 1, f"the group holds {len(rules)} rules after a replayed create, expected 1"
    stored = rules[0]
    assert (stored["CreatorRequestId"], stored["Name"], stored["Priority"]) == (token, rule_name, 100), (
        f"the stored rule is {stored['CreatorRequestId']!r}/{stored['Name']!r}/{stored['Priority']!r}, "
        f"expected {token!r}/{rule_name!r}/100"
    )

    count = r53.get_firewall_rule_group(FirewallRuleGroupId=group_id)["FirewallRuleGroup"]["RuleCount"]
    assert count == 1, f"GetFirewallRuleGroup reports RuleCount {count!r} after a replayed create, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
