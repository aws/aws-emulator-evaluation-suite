"""create-firewall-rule-auto-allowlist-import-list-id-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-firewall-rule-auto-allowlist-import-list-id-length-bounds-rejected'
GROUP = 'firewall-rules'
SERVICES = ['route53resolver']

_TRACE_TAIL = re.compile(r' Trace Id: "1-[0-9a-f]{8}-[0-9a-f]{24}"')
_LIST_ID = re.compile(r"rslvr-fdl-[0-9a-f]{16}")
_GROUP_ID = re.compile(r"rslvr-frg-[0-9a-f]{16}")
_PROTECTION_ID = re.compile(r"rslvr-ftp-[0-9a-f]{16}")
# An AutoAllowlist rule stays CREATING for minutes while it is provisioned.
_RULE_READY_WAIT_S = 600
_GONE_WAIT_S = 180
_PRIORITY = 100


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 45))


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the rule was created, answering {answer!r}")


def _untraced(message: str) -> str:
    """The message with its trailing trace id removed; raise when it carries none."""
    head, sep, tail = message.partition(" Trace Id: ")
    assert sep and _TRACE_TAIL.fullmatch(sep + tail), f"no trailing trace id in {message!r}"
    return head


def _rules(r53r, group_id: str) -> list[dict]:
    out: list[dict] = []
    for page in r53r.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        out.extend(page["FirewallRules"])
    return out


def _rule_settled(r53r, group_id: str, budget_s: float) -> list[dict]:
    """Poll the group's rules until none is CREATING; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        rules = _rules(r53r, group_id)
        if rules and all(r.get("Status") != "CREATING" for r in rules):
            return rules
        if time.monotonic() > deadline:
            states = [r.get("Status") for r in rules]
            raise AssertionError(f"rules still {states!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_rule(r53r, group_id: str, protection_id: str, managed_id: str, budget_s: float) -> None:
    """Wait for the rule to leave CREATING, delete it, then wait until it and its managed list are gone."""
    deadline = time.monotonic() + budget_s
    while any(r.get("Status") == "CREATING" for r in _rules(r53r, group_id)):
        if time.monotonic() > deadline:
            raise AssertionError("the rule never left CREATING, so it was not deleted")
        time.sleep(2)
    try:
        r53r.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=protection_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and not _rules(r53r, group_id):
                return
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"rule or its managed list {managed_id!r} still present after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AutoAllowlist import list id of 64 characters is looked up (not found) and one of 65 is
    refused by the length bound; neither makes a rule, and importing an owned list does.
    """
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-aaimp-g"),
        Name=ctx.unique_name("sim2real-behav-rsv-aaimp")[:64],
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert _GROUP_ID.fullmatch(group_id), f"the rule group id {group_id!r} is not a rule group id"
    source_id = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-aaimp-l"),
        Name=ctx.unique_name("sim2real-behav-rsv-aasrc")[:64],
        Tags=tag,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda i=source_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
        "ResourceNotFoundException",
    ))
    assert _LIST_ID.fullmatch(source_id), f"the domain list id {source_id!r} is not a domain list id"

    rule_name = ctx.unique_name("sim2real-aaimp-rule")[:64]

    def creating(import_id: str):
        return lambda: r53r.create_firewall_rule(
            CreatorRequestId=ctx.unique_name("sim2real-aaimp-r"),
            FirewallRuleGroupId=group_id,
            Name=rule_name,
            Priority=_PRIORITY,
            Action="ALLOW",
            FirewallRuleType={"AutoAllowlist": {
                "InitialDataTimeframeHours": 1,
                "ImportFromFirewallDomainListId": import_id,
            }},
        )

    at_max = "rslvr-fdl-" + "c" * 54
    over_max = at_max + "c"
    assert (len(at_max), len(over_max)) == (64, 65)

    code, message = _refused(creating(at_max))
    got = (code, _untraced(message))
    assert got == ("ResourceNotFoundException", f'[RSLVR-02025] Can’t find the resource with ID "{at_max}".'), (
        f"a 64-character import list id gave {got!r}"
    )

    got = _refused(creating(over_max))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over_max}' at "
        "'firewallRuleType.autoAllowlist.importFromFirewallDomainListId' failed to satisfy "
        "constraint: Member must have length less than or equal to 64",
    )
    assert got == expected, f"a 65-character import list id gave {got!r}"
    assert _rules(r53r, group_id) == [], "a refused create left a rule in the group"

    made = creating(source_id)()["FirewallRule"]
    protection_id = made["FirewallThreatProtectionId"]
    managed_id = made["FirewallRuleType"]["AutoAllowlist"]["AutoAllowlistFirewallDomainListId"]
    ctx.on_cleanup(lambda g=group_id, p=protection_id, m=managed_id: _drop_rule(
        r53r, g, p, m, _budget(ctx, _RULE_READY_WAIT_S)))
    assert _PROTECTION_ID.fullmatch(protection_id), f"the rule id {protection_id!r} is not a rule id"
    assert _LIST_ID.fullmatch(managed_id) and managed_id != source_id, (
        f"managed list id {managed_id!r} is not a new domain list id"
    )

    rules = _rule_settled(r53r, group_id, _budget(ctx, _RULE_READY_WAIT_S))
    assert len(rules) == 1, f"the group lists {len(rules)} rules, not the one created"
    rule = rules[0]
    seen = (rule["Name"], rule["Priority"], rule["Status"], rule["FirewallRuleType"]["AutoAllowlist"])
    want = (rule_name, _PRIORITY, "COMPLETE", {
        "AutoAllowlistFirewallDomainListId": managed_id,
        "ImportFromFirewallDomainListId": source_id,
        "InitialDataTimeframeHours": 1,
    })
    assert seen == want, f"the listed rule reads {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
