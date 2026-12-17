"""update-firewall-rule-id-one-past-length-limit-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-firewall-rule-id-one-past-length-limit-rejected"
GROUP = "input-validation"
SERVICES = ["route53resolver"]

# Ids of exactly 64 characters (the documented maximum) and 65, which name nothing.
_GROUP_AT_LIMIT = "rslvr-frg-" + "4d" * 27
_GROUP_PAST_LIMIT = _GROUP_AT_LIMIT + "4"
_LIST_AT_LIMIT = "rslvr-fdl-" + "c7" * 27
_LIST_PAST_LIMIT = _LIST_AT_LIMIT + "c"
_TRACE_SUFFIX = re.compile(r' Trace Id: "[^"]+"$')


def _refusal(fn):
    """(Error.Code, Error.Message) of the error fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _without_trace(message: str) -> str:
    """The message with its required per-request Trace Id suffix removed."""
    match = _TRACE_SUFFIX.search(message)
    assert match, f"expected the message to end with a Trace Id suffix, got {message!r}"
    return message[: match.start()]


def _too_long(value: str, member: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at '{member}' failed to satisfy "
        "constraint: Member must have length less than or equal to 64"
    )


def _teardown(undo):
    """Run undo(); only ResourceNotFoundException means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _priority(r53r, group_id: str, list_id: str):
    pages = r53r.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id)
    found = [
        rule["Priority"]
        for page in pages
        for rule in page["FirewallRules"]
        if rule["FirewallDomainListId"] == list_id
    ]
    assert len(found) == 1, f"expected one rule on the domain list, got priorities {found!r}"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFirewallRule refuses a 65-character rule group or domain list id before any lookup and
    changes nothing, while 64-character ids pass validation and are looked up as unknown resources.
    """
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    list_id = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-behav-cr-"),
        Name=ctx.unique_name("sim2real-behav-idlen-list-"),
        Tags=tag,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=list_id))
    )
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id {list_id!r}"

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-behav-cr-"),
        Name=ctx.unique_name("sim2real-behav-idlen-group-"),
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: r53r.delete_firewall_rule_group(FirewallRuleGroupId=group_id))
    )
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"

    r53r.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-behav-cr-"),
        FirewallRuleGroupId=group_id,
        FirewallDomainListId=list_id,
        Priority=200,
        Action="BLOCK",
        BlockResponse="NXDOMAIN",
        Name=ctx.unique_name("sim2real-behav-idlen-rule-"),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: r53r.delete_firewall_rule(
                FirewallRuleGroupId=group_id, FirewallDomainListId=list_id
            )
        )
    )

    got = _refusal(
        lambda: r53r.update_firewall_rule(
            FirewallRuleGroupId=_GROUP_PAST_LIMIT, FirewallDomainListId=list_id, Priority=201
        )
    )
    want = ("ValidationException", _too_long(_GROUP_PAST_LIMIT, "firewallRuleGroupId"))
    assert got == want, f"65-character rule group id: expected {want!r}, got {got!r}"

    got = _refusal(
        lambda: r53r.update_firewall_rule(
            FirewallRuleGroupId=group_id, FirewallDomainListId=_LIST_PAST_LIMIT, Priority=202
        )
    )
    want = ("ValidationException", _too_long(_LIST_PAST_LIMIT, "firewallDomainListId"))
    assert got == want, f"65-character domain list id: expected {want!r}, got {got!r}"

    kept = _priority(r53r, group_id, list_id)
    assert kept == 200, f"a refused update changed the rule's priority to {kept!r}"

    code, message = _refusal(
        lambda: r53r.update_firewall_rule(
            FirewallRuleGroupId=_GROUP_AT_LIMIT, FirewallDomainListId=list_id, Priority=201
        )
    )
    got = (code, _without_trace(message))
    want = (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{_GROUP_AT_LIMIT}".',
    )
    assert got == want, f"64-character rule group id: expected {want!r}, got {got!r}"

    code, message = _refusal(
        lambda: r53r.update_firewall_rule(
            FirewallRuleGroupId=group_id, FirewallDomainListId=_LIST_AT_LIMIT, Priority=202
        )
    )
    got = (code, _without_trace(message))
    want = (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{_LIST_AT_LIMIT}".',
    )
    assert got == want, f"64-character domain list id: expected {want!r}, got {got!r}"

    updated = r53r.update_firewall_rule(
        FirewallRuleGroupId=group_id, FirewallDomainListId=list_id, Priority=203
    )["FirewallRule"]
    assert updated["Priority"] == 203, f"update answered priority {updated['Priority']!r}"
    stored = _priority(r53r, group_id, list_id)
    assert stored == 203, f"after an accepted update the rule reads priority {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
