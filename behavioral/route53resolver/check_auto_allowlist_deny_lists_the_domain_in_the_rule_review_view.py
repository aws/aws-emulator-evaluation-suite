"""auto-allowlist-deny-lists-the-domain-in-the-rule-review-view."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'auto-allowlist-deny-lists-the-domain-in-the-rule-review-view'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_RULE_SETTLE_BUDGET_S = 600
_KEEP = "kept-host.example.org"
_DENY = "refused-host.example.org"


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


def _rule_state(r53r, group_id: str, ftp_id: str):
    for page in r53r.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        for rule in page["FirewallRules"]:
            if rule.get("FirewallThreatProtectionId") == ftp_id:
                return rule["Status"]
    return None


def _names(r53r, **selector) -> list[str]:
    found: list[str] = []
    request = dict(selector)
    while True:
        page = r53r.list_firewall_rule_domains(**request)
        found.extend(d["DomainName"] for d in page["Domains"])
        if not page.get("NextToken"):
            return sorted(found)
        request["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The threat protection id GetFirewallDomainList returns for a managed list opens the rule's
    review view: a domain denied on that list is listed DENIED there and leaves the allowlist.
    """
    r53r = ctx.client("route53resolver")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-aal-deny-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_ignoring_missing(
        lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"

    created = r53r.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Name=ctx.unique_name("sim2real-aal-deny-rule-"),
        Priority=200,
        Action="ALLOW",
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
    )["FirewallRule"]
    ftp_id = created["FirewallThreatProtectionId"]
    ctx.on_cleanup(_ignoring_missing(
        lambda g=group_id, f=ftp_id: r53r.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallThreatProtectionId=f),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-ftp-[0-9a-f]+", ftp_id), f"threat protection id {ftp_id!r}"
    managed_id = created["FirewallRuleType"]["AutoAllowlist"]["AutoAllowlistFirewallDomainListId"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", managed_id), f"managed list id {managed_id!r}"

    _wait_for(lambda: _rule_state(r53r, group_id, ftp_id), lambda s: s == "COMPLETE",
              _limit(ctx, _RULE_SETTLE_BUDGET_S), "AutoAllowlist rule COMPLETE")

    def list_status():
        return r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)[
            "FirewallDomainList"]["Status"]

    r53r.update_firewall_domains(
        FirewallDomainListId=managed_id, Operation="ADD", Domains=[_KEEP, _DENY])
    _wait_for(list_status, lambda s: s == "COMPLETE", _limit(ctx, 120), "managed list COMPLETE")

    described = r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)
    view_id = described.get("FirewallThreatProtectionId")
    assert view_id == ftp_id, (
        f"GetFirewallDomainList returned FirewallThreatProtectionId {view_id!r}, not the rule's"
    )
    assert described.get("FirewallRuleGroupId") == group_id, (
        f"GetFirewallDomainList returned FirewallRuleGroupId {described.get('FirewallRuleGroupId')!r}"
    )
    assert described["FirewallDomainList"]["ManagedListType"] == "AUTOALLOWLIST", (
        f"managed list type {described['FirewallDomainList'].get('ManagedListType')!r}"
    )

    r53r.update_firewall_domains(FirewallDomainListId=managed_id, Operation="DENY", Domains=[_DENY])
    _wait_for(list_status, lambda s: s == "COMPLETE", _limit(ctx, 120), "managed list COMPLETE")

    by_view = {"FirewallRuleGroupId": group_id, "FirewallThreatProtectionId": view_id}
    denied = _wait_for(
        lambda: _names(r53r, **by_view, QueryOptions={"DomainStatus": "DENIED"}),
        lambda names: _DENY in names, _limit(ctx, 120), "denied domain in the DENIED view")
    # The review view names a domain without the trailing dot the managed-list view adds.
    assert denied == [_DENY], f"DENIED view lists {denied!r}"

    allowlist = _wait_for(
        lambda: _names(r53r, FirewallRuleGroupId=group_id, FirewallDomainListId=managed_id),
        lambda names: _DENY + "." not in names, _limit(ctx, 120), "denied domain off the allowlist")
    assert allowlist == [_KEEP + "."], f"managed list view after DENY lists {allowlist!r}"

    count = r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)[
        "FirewallDomainList"]["DomainCount"]
    assert count == 1, f"managed list DomainCount after DENY is {count!r}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
