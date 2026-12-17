"""auto-allowlist-rule-builds-though-rule-types-never-list-it."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-allowlist-rule-builds-though-rule-types-never-list-it"
GROUP = "dns-firewall"
SERVICES = ["route53resolver"]

_VARIANT = "AutoAllowlist"
_LISTED_VARIANT = "DnsThreatProtection"
_LOOKBACK_HOURS = 2
# The rule reads its look-back window before it settles, which can take minutes.
_SETTLE_DEADLINE_S = 900.0


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo``; only the listed not-found codes are taken as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _until(read, ok, limit_s: float, label: str):
    """Read at most 2 s apart until ``ok(value)``; raise with the last value when time runs out."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _limit(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(10.0, min(wanted, left - 90.0))


def _rule_types(rsv, **flt) -> list[dict]:
    rows: list[dict] = []
    for page in rsv.get_paginator("list_firewall_rule_types").paginate(**flt):
        rows.extend(page.get("FirewallRuleTypes", []))
    return rows


def _group_rule(rsv, group_id: str, ftp_id: str):
    """The group's rule with ``ftp_id`` as ListFirewallRules returns it, or None."""
    for page in rsv.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        for rule in page.get("FirewallRules", []):
            if rule.get("FirewallThreatProtectionId") == ftp_id:
                return rule
    return None


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleTypes never lists the AutoAllowlist variant, filtered or not, yet
    CreateFirewallRule accepts it and the rule reads back with its own managed domain list.
    """
    rsv = ctx.client("route53resolver")

    everything = _rule_types(rsv)
    variants = {row.get("RuleType") for row in everything}
    assert _LISTED_VARIANT in variants, f"unfiltered listing lacks {_LISTED_VARIANT}: {variants!r}"
    assert _VARIANT not in variants, f"unfiltered listing names {_VARIANT}: {variants!r}"

    listed = _rule_types(rsv, RuleType=_LISTED_VARIANT)
    assert listed and {r.get("RuleType") for r in listed} == {_LISTED_VARIANT}, (
        f"the {_LISTED_VARIANT} filter listed {listed!r}")
    unlisted = _rule_types(rsv, RuleType=_VARIANT)
    assert unlisted == [], f"the {_VARIANT} filter listed {unlisted!r}"

    group_id = rsv.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-behav-aalt-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_gone_ok(
        lambda g=group_id: rsv.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))

    rule_name = ctx.unique_name("sim2real-behav-aalt-")
    made = rsv.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Name=rule_name,
        Priority=200,
        Action="ALLOW",
        FirewallRuleType={_VARIANT: {"InitialDataTimeframeHours": _LOOKBACK_HOURS}},
    )["FirewallRule"]
    ftp_id = made.get("FirewallThreatProtectionId", "")
    ctx.on_cleanup(_gone_ok(
        lambda g=group_id, f=ftp_id: rsv.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallThreatProtectionId=f),
        "ResourceNotFoundException"))
    assert ftp_id.startswith("rslvr-ftp-"), f"created rule carries threat protection id {ftp_id!r}"
    managed_id = made.get("FirewallRuleType", {}).get(_VARIANT, {}).get(
        "AutoAllowlistFirewallDomainListId", "")
    assert managed_id.startswith("rslvr-fdl-"), f"created rule names managed list {managed_id!r}"

    shown = made.get("FirewallRuleType", {}).get(_VARIANT, {})
    assert shown.get("InitialDataTimeframeHours") == _LOOKBACK_HOURS, (
        f"created rule echoes look-back {shown!r}, sent {_LOOKBACK_HOURS}")
    assert (made.get("Action"), made.get("FirewallDomainRedirectionAction")) == (
        "ALLOW", "INSPECT_REDIRECTION_DOMAIN"), (
        f"created rule action and redirection {made.get('Action')!r}, "
        f"{made.get('FirewallDomainRedirectionAction')!r}")

    read_back = _until(lambda: _group_rule(rsv, group_id, ftp_id), lambda r: r is not None,
                       _limit(ctx, 60), "the new rule listed by ListFirewallRules")
    assert read_back.get("FirewallRuleType") == made.get("FirewallRuleType"), (
        f"ListFirewallRules shows rule type {read_back.get('FirewallRuleType')!r}, "
        f"CreateFirewallRule returned {made.get('FirewallRuleType')!r}")

    managed = rsv.get_firewall_domain_list(FirewallDomainListId=managed_id)["FirewallDomainList"]
    want_name = f"AutoAllowlist - {rule_name}"[:64]
    assert (managed.get("Name"), managed.get("ManagedListType"), managed.get("DomainCount")) == (
        want_name, "AUTOALLOWLIST", 0), (
        f"managed list reads name {managed.get('Name')!r}, type "
        f"{managed.get('ManagedListType')!r}, {managed.get('DomainCount')!r} domains")

    # The rule reads its look-back window in the background before it settles.
    settled = _until(lambda: _group_rule(rsv, group_id, ftp_id),
                     lambda r: r is not None and r.get("Status") == "COMPLETE",
                     _limit(ctx, _SETTLE_DEADLINE_S), "AutoAllowlist rule status COMPLETE")
    assert settled.get("FirewallRuleType") == made.get("FirewallRuleType"), (
        f"settled rule type {settled.get('FirewallRuleType')!r}")

    rsv.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=ftp_id)
    _until(lambda: _group_rule(rsv, group_id, ftp_id), lambda r: r is None,
           _limit(ctx, 120), "deleted rule absent from ListFirewallRules")

    def managed_read() -> tuple[str, str]:
        try:
            rsv.get_firewall_domain_list(FirewallDomainListId=managed_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        return "<still readable>", ""

    gone = _until(managed_read, lambda r: r[0] != "<still readable>", _limit(ctx, 180),
                  "the rule's managed domain list deleted with it")
    code, message = gone
    text, marker, trace = message.partition(' Trace Id: "')
    assert marker and trace.endswith('"'), f"not-found message carries no trace id: {message!r}"
    assert (code, text) == (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can\u2019t find the resource with ID "{managed_id}".',
    ), f"managed list read after delete gave {gone!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
