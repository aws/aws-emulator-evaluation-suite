"""list-firewall-rule-types-omits-auto-allowlist-batch-create-accepts."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-firewall-rule-types-omits-auto-allowlist-batch-create-accepts'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_RULE_READY_BUDGET_S = 600
_VARIANT = "AutoAllowlist"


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


def _rule_types(rsv, **filters) -> list[dict]:
    rows: list[dict] = []
    kwargs = {"MaxResults": 100, **filters}
    while True:
        page = rsv.list_firewall_rule_types(**kwargs)
        rows.extend(page.get("FirewallRuleTypes", []))
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]


def _group_rules(rsv, group_id: str) -> list[dict]:
    rules: list[dict] = []
    for page in rsv.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        rules.extend(page["FirewallRules"])
    return rules


def _status_of(rsv, group_id: str, ftp_id: str) -> str:
    for rule in _group_rules(rsv, group_id):
        if rule.get("FirewallThreatProtectionId") == ftp_id:
            return rule.get("Status", "")
    return "absent"


def _delete_rule(ctx, rsv, group_id: str, ftp_id: str) -> None:
    """Delete the rule once it settles; the group cannot go while the rule still lists."""
    _until(lambda: _status_of(rsv, group_id, ftp_id), lambda s: s != "CREATING",
           _cap(ctx, _RULE_READY_BUDGET_S, 5.0), "AutoAllowlist rule out of CREATING")
    try:
        rsv.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=ftp_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _status_of(rsv, group_id, ftp_id), lambda s: s == "absent",
           _cap(ctx, 300, 5.0), "AutoAllowlist rule deleted")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleTypes never lists the AutoAllowlist variant, unfiltered or filtered by its
    name, yet BatchCreateFirewallRule creates an AutoAllowlist rule that ListFirewallRules returns.
    """
    rsv = ctx.client("route53resolver")

    listed = _rule_types(rsv)
    variants = sorted({row.get("RuleType", "") for row in listed})
    assert listed and "" not in variants, f"the unfiltered listing gave variants {variants!r}"
    assert _VARIANT not in variants, f"the unfiltered listing names {_VARIANT}: {variants!r}"
    probe = variants[0]
    narrowed = sorted({row.get("RuleType", "") for row in _rule_types(rsv, RuleType=probe)})
    assert narrowed == [probe], f"filtering by listed variant {probe!r} gave {narrowed!r}"
    by_name = _rule_types(rsv, RuleType=_VARIANT)
    assert by_name == [], f"filtering by {_VARIANT} listed {by_name!r}"

    group_id = rsv.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-r53r-types-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    _assert_id(group_id, "rslvr-frg-", "the rule group id")
    ctx.on_cleanup(_teardown(
        lambda g=group_id: rsv.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))

    rule_name = ctx.unique_name("sim2real-r53r-types-aal-")
    answer = rsv.batch_create_firewall_rule(CreateFirewallRuleEntries=[{
        "CreatorRequestId": str(uuid.uuid4()),
        "FirewallRuleGroupId": group_id,
        "Name": rule_name,
        "Priority": 20,
        "Action": "ALLOW",
        "FirewallRuleType": {_VARIANT: {"InitialDataTimeframeHours": 2}},
    }])
    created = answer.get("CreatedFirewallRules", [])
    for rule in created:
        ctx.on_cleanup(lambda g=group_id, f=rule.get("FirewallThreatProtectionId", ""):
                       _delete_rule(ctx, rsv, g, f))
    errors = answer.get("CreateErrors", [])
    assert errors == [] and len(created) == 1, (
        f"the AutoAllowlist entry gave errors {errors!r} and created {created!r}")
    ftp_id = created[0].get("FirewallThreatProtectionId", "")
    _assert_id(ftp_id, "rslvr-ftp-", "the created rule's threat protection id")
    config = created[0].get("FirewallRuleType", {}).get(_VARIANT, {})
    assert config.get("InitialDataTimeframeHours") == 2, f"the created rule's config {config!r}"
    _assert_id(config.get("AutoAllowlistFirewallDomainListId"), "rslvr-fdl-",
               "the created rule's managed list id")

    _until(lambda: _status_of(rsv, group_id, ftp_id), lambda s: s == "COMPLETE",
           _cap(ctx, _RULE_READY_BUDGET_S), "AutoAllowlist rule COMPLETE")
    rows = [(r.get("Name"), r.get("FirewallThreatProtectionId"),
             sorted(r.get("FirewallRuleType", {})))
            for r in _group_rules(rsv, group_id)]
    assert rows == [(rule_name, ftp_id, [_VARIANT])], f"the rule group lists {rows!r}"

    after = sorted({row.get("RuleType", "") for row in _rule_types(rsv)})
    assert _VARIANT not in after, f"with an AutoAllowlist rule in place the listing names {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
