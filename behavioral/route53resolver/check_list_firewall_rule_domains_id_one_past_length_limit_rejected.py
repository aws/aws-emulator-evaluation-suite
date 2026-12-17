"""list-firewall-rule-domains-id-one-past-length-limit-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-rule-domains-id-one-past-length-limit-rejected"
GROUP = "input-validation"
SERVICES = ["route53resolver"]

# Ids of exactly 64 characters (the documented maximum) and 65, which name nothing.
_GROUP_AT_LIMIT = "rslvr-frg-" + "9e" * 27
_GROUP_PAST_LIMIT = _GROUP_AT_LIMIT + "9"
_THREAT_AT_LIMIT = "rslvr-ftp-" + "3b" * 27
_THREAT_PAST_LIMIT = _THREAT_AT_LIMIT + "3"
_TRACE_SUFFIX = re.compile(r' Trace Id: "[^"]+"$')


def _refusal(fn):
    """(Error.Code, Error.Message) of the error fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"expected the listing to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleDomains refuses a 65-character rule group or threat protection id before any
    lookup, while 64-character ids pass validation and are looked up, the rule within its group.
    """
    r53r = ctx.client("route53resolver")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-behav-cr-"),
        Name=ctx.unique_name("sim2real-behav-domlen-group-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: r53r.delete_firewall_rule_group(FirewallRuleGroupId=group_id))
    )
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"

    got = _refusal(
        lambda: r53r.list_firewall_rule_domains(
            FirewallRuleGroupId=_GROUP_PAST_LIMIT, FirewallThreatProtectionId=_THREAT_AT_LIMIT
        )
    )
    want = ("ValidationException", _too_long(_GROUP_PAST_LIMIT, "firewallRuleGroupId"))
    assert got == want, f"65-character rule group id: expected {want!r}, got {got!r}"

    got = _refusal(
        lambda: r53r.list_firewall_rule_domains(
            FirewallRuleGroupId=group_id, FirewallThreatProtectionId=_THREAT_PAST_LIMIT
        )
    )
    want = ("ValidationException", _too_long(_THREAT_PAST_LIMIT, "firewallThreatProtectionId"))
    assert got == want, f"65-character threat protection id: expected {want!r}, got {got!r}"

    code, message = _refusal(
        lambda: r53r.list_firewall_rule_domains(
            FirewallRuleGroupId=_GROUP_AT_LIMIT, FirewallThreatProtectionId=_THREAT_AT_LIMIT
        )
    )
    got = (code, _without_trace(message))
    want = (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{_GROUP_AT_LIMIT}".',
    )
    assert got == want, f"64-character rule group id: expected {want!r}, got {got!r}"

    code, message = _refusal(
        lambda: r53r.list_firewall_rule_domains(
            FirewallRuleGroupId=group_id, FirewallThreatProtectionId=_THREAT_AT_LIMIT
        )
    )
    text = _without_trace(message)
    assert text.count(group_id) == 1, f"expected the message to name the rule group, got {text!r}"
    got = (code, text.replace(group_id, "<rule-group-id>"))
    want = (
        "ResourceNotFoundException",
        '[RSLVR-02004] Can’t locate the rule for the Firewall rule group ID: "<rule-group-id>" '
        f'and Firewall threat protection ID "{_THREAT_AT_LIMIT}".',
    )
    assert got == want, f"64-character threat protection id: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
