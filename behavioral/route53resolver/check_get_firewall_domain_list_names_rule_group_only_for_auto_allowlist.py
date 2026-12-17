"""get-firewall-domain-list-names-rule-group-only-for-auto-allowlist."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-firewall-domain-list-names-rule-group-only-for-auto-allowlist'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']


def _refused(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _untraced(message: str) -> str:
    """``message`` without the quoted trace id AWS appends; a message lacking one raises."""
    head, marker, trace = message.rpartition(' Trace Id: "')
    assert marker and trace.endswith('"'), f"no trailing trace id in {message!r}"
    return head


def _swallow_missing(delete, *codes: str):
    """A teardown calling ``delete()`` that treats only ``codes`` as already gone."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 60.0))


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


def _rule_state(r53r, group_id: str, rule_key: str) -> str:
    """Status of the group's rule whose threat protection id is ``rule_key``; ABSENT if unlisted."""
    for page in r53r.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        for rule in page["FirewallRules"]:
            if rule.get("FirewallThreatProtectionId") == rule_key:
                return rule.get("Status", "")
    return "ABSENT"


def _list_state(r53r, list_id: str) -> str:
    try:
        return r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFirewallDomainList names the owning rule group for an AutoAllowlist rule's managed list,
    omits FirewallRuleGroupId for a customer list, and the managed list goes with its rule.
    """
    r53r = ctx.client("route53resolver")

    own_list = r53r.create_firewall_domain_list(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-behav-fdl-cust-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda i=own_list: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
        "ResourceNotFoundException"))
    assert isinstance(own_list, str) and re.fullmatch(r"rslvr-fdl-[0-9a-f]+", own_list), (
        f"the create returned domain list id {own_list!r}")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-behav-frg-aal-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))
    assert isinstance(group_id, str) and re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), (
        f"the create returned rule group id {group_id!r}")

    rule_name = ctx.unique_name("sim2real-behav-aal-")
    created = r53r.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Name=rule_name,
        Priority=200,
        Action="ALLOW",
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
    )["FirewallRule"]
    rule_key = created.get("FirewallThreatProtectionId")
    ctx.on_cleanup(_swallow_missing(
        lambda g=group_id, k=rule_key: r53r.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallThreatProtectionId=k),
        "ResourceNotFoundException"))
    managed_id = created.get("FirewallRuleType", {}).get("AutoAllowlist", {}).get(
        "AutoAllowlistFirewallDomainListId")
    assert isinstance(rule_key, str) and re.fullmatch(r"rslvr-ftp-[0-9a-f]+", rule_key), (
        f"the rule create returned threat protection id {rule_key!r}")
    assert isinstance(managed_id, str) and re.fullmatch(r"rslvr-fdl-[0-9a-f]+", managed_id), (
        f"the rule names managed list {managed_id!r}")
    assert managed_id != own_list, "the rule's managed list has the customer list's id"

    # The rule seeds its list from a look-back window in the background; wait for it to settle.
    _until(lambda: _rule_state(r53r, group_id, rule_key), lambda s: s == "COMPLETE",
           _budget(ctx, 600.0), "AutoAllowlist rule")

    managed = r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)
    assert managed.get("FirewallRuleGroupId") == group_id, (
        f"the managed list names rule group {managed.get('FirewallRuleGroupId')!r}, "
        "expected the group holding its rule")
    assert managed.get("FirewallThreatProtectionId") == rule_key, (
        f"the managed list names rule {managed.get('FirewallThreatProtectionId')!r}")
    body = managed["FirewallDomainList"]
    assert (body["Id"], body.get("ManagedListType")) == (managed_id, "AUTOALLOWLIST"), (
        f"the managed list reads {body!r}")

    customer = r53r.get_firewall_domain_list(FirewallDomainListId=own_list)
    assert "FirewallRuleGroupId" not in customer, (
        f"a customer list names rule group {customer.get('FirewallRuleGroupId')!r}")
    assert customer["FirewallDomainList"]["Id"] == own_list, (
        f"the customer list read returned {customer['FirewallDomainList']!r}")
    assert "ManagedListType" not in customer["FirewallDomainList"], (
        f"a customer list reads {customer['FirewallDomainList']!r}")

    r53r.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=rule_key)
    _until(lambda: _rule_state(r53r, group_id, rule_key), lambda s: s == "ABSENT",
           _budget(ctx, 120.0), "deleted rule")
    _until(lambda: _list_state(r53r, managed_id), lambda s: s == "GONE",
           _budget(ctx, 120.0), "managed list once its rule is deleted")
    code, msg = _refused(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=managed_id))
    assert (code, _untraced(msg)) == (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{managed_id}".',
    ), f"reading the managed list of a deleted rule gave {code!r}: {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
