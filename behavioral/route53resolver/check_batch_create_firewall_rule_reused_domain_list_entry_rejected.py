"""batch-create-firewall-rule-reused-domain-list-entry-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-firewall-rule-reused-domain-list-entry-rejected"
GROUP = "firewall-rule-batch"
SERVICES = ["route53resolver"]

_TAGS = [{"Key": "sim2real", "Value": "batch-create-reused-list"}]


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


def _new_list(ctx, r53, label: str) -> str:
    """A fresh empty domain list, deleted at the end."""
    list_id = r53.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name(f"sim2real-bcfr-{label}-"),
        Name=ctx.unique_name(f"sim2real-bcfr-{label}-"),
        Tags=_TAGS,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda d=list_id: r53.delete_firewall_domain_list(FirewallDomainListId=d),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id {list_id!r}"
    return list_id


def _rules(r53, group_id: str) -> dict:
    """Name -> rule for every rule ListFirewallRules reports in ``group_id``."""
    return {
        r["Name"]: r
        for page in r53.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id)
        for r in page["FirewallRules"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """In one BatchCreateFirewallRule request, an entry reusing a domain list that a rule of the
    group already uses is reported in CreateErrors and creates nothing, while the entry on a
    fresh domain list is created.
    """
    r53 = ctx.client("route53resolver")

    group_id = r53.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-bcfr-g-"),
        Name=ctx.unique_name("sim2real-bcfr-grp-"),
        Tags=_TAGS,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda g=group_id: r53.delete_firewall_rule_group(FirewallRuleGroupId=g),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"

    used_list = _new_list(ctx, r53, "used")
    fresh_list = _new_list(ctx, r53, "fresh")

    first_name = ctx.unique_name("sim2real-bcfr-first-")
    r53.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-bcfr-r-"),
        FirewallRuleGroupId=group_id,
        FirewallDomainListId=used_list,
        Priority=120,
        Action="ALLOW",
        Name=first_name,
    )
    ctx.on_cleanup(
        _teardown(lambda g=group_id, d=used_list: r53.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallDomainListId=d), "ResourceNotFoundException")
    )
    # Any rule the batch creates on the fresh list is removed too.
    ctx.on_cleanup(
        _teardown(lambda g=group_id, d=fresh_list: r53.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallDomainListId=d), "ResourceNotFoundException")
    )

    good_name = ctx.unique_name("sim2real-bcfr-good-")
    dup_name = ctx.unique_name("sim2real-bcfr-dup-")
    resp = r53.batch_create_firewall_rule(CreateFirewallRuleEntries=[
        {
            "CreatorRequestId": ctx.unique_name("sim2real-bcfr-r-"),
            "FirewallRuleGroupId": group_id,
            "FirewallDomainListId": fresh_list,
            "Priority": 130,
            "Action": "ALERT",
            "Name": good_name,
        },
        {
            "CreatorRequestId": ctx.unique_name("sim2real-bcfr-r-"),
            "FirewallRuleGroupId": group_id,
            "FirewallDomainListId": used_list,
            "Priority": 140,
            "Action": "ALERT",
            "Name": dup_name,
        },
    ])
    created = [r["Name"] for r in resp.get("CreatedFirewallRules", [])]
    errors = resp.get("CreateErrors", [])
    assert created == [good_name], f"CreatedFirewallRules named {created!r}, expected only {good_name!r}"
    assert len(errors) == 1, f"expected one CreateErrors entry, got {errors!r}"
    got = (errors[0].get("FirewallRule", {}).get("Name"), errors[0].get("Code"),
           errors[0].get("Message"))
    want = (
        dup_name,
        "ValidationException",
        f"[RSLVR-02202] You can’t associate a rule with this DNS Firewall rule group "
        f"\"{group_id}\". It already has a rule associated with the domain list \"{used_list}\".",
    )
    assert got == want, f"the reused-list entry was reported as {got!r}, expected {want!r}"

    rules = _rules(r53, group_id)
    assert set(rules) == {first_name, good_name}, (
        f"the group holds rules {sorted(rules)!r}, expected the first rule and the good entry"
    )
    first = rules[first_name]
    assert (first["Priority"], first["Action"]) == (120, "ALLOW"), (
        f"the reused-list entry changed the existing rule: {first!r}"
    )
    assert rules[good_name]["FirewallDomainListId"] == fresh_list, (
        f"the good entry landed on {rules[good_name].get('FirewallDomainListId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
