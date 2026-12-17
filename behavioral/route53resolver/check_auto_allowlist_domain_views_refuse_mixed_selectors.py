"""auto-allowlist-domain-views-refuse-mixed-selectors."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'auto-allowlist-domain-views-refuse-mixed-selectors'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_RULE_READY_BUDGET_S = 600
_APPROVED = "approved.example.net"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _without_trace(message: str) -> str:
    """The message with its trailing quoted trace id cut off; raises when it carries none."""
    message_text, sep, trace = message.rpartition(' Trace Id: "')
    assert sep and len(trace) > 1 and trace.endswith('"'), f"no quoted trace id in {message!r}"
    return message_text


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


def _wait_seconds(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(10.0, min(ceiling, left - 60.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)`` holds, at most 2 s apart, within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _rule_status(r53r, group_id: str, ftp_id: str):
    """The status of the group's rule with ``ftp_id``, or "absent" when the group lists none."""
    pages = r53r.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id)
    for page in pages:
        for rule in page["FirewallRules"]:
            if rule.get("FirewallThreatProtectionId") == ftp_id:
                return rule.get("Status")
    return "absent"


def _domain_names(r53r, **selector) -> list[str]:
    names: list[str] = []
    kwargs = dict(selector)
    while True:
        page = r53r.list_firewall_rule_domains(**kwargs)
        names.extend(d["DomainName"] for d in page.get("Domains", []))
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleDomains takes the rule view or the managed-list view, never both, and query
    options only in the rule view; each refused request has a succeeding legal neighbour, and the
    rule view is not found once the AutoAllowlist rule is deleted.
    """
    r53r = ctx.client("route53resolver")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-behav-aal-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda gid=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=gid),
        "ResourceNotFoundException",
    ))

    rule = r53r.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Name=ctx.unique_name("sim2real-behav-aal-rule-"),
        Priority=100,
        Action="ALLOW",
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
    )["FirewallRule"]
    ftp_id = rule.get("FirewallThreatProtectionId", "")
    ctx.on_cleanup(_teardown(
        lambda gid=group_id, fid=ftp_id: r53r.delete_firewall_rule(
            FirewallRuleGroupId=gid, FirewallThreatProtectionId=fid),
        "ResourceNotFoundException",
    ))
    assert ftp_id.startswith("rslvr-ftp-"), f"rule threat protection id {ftp_id!r}"
    list_id = rule.get("FirewallRuleType", {}).get("AutoAllowlist", {}).get(
        "AutoAllowlistFirewallDomainListId", "")
    assert list_id.startswith("rslvr-fdl-"), f"managed domain list id {list_id!r}"

    # The rule reads the look-back window in the background; let it finish before deleting it.
    _poll(lambda: _rule_status(r53r, group_id, ftp_id), lambda s: s == "COMPLETE",
          _wait_seconds(ctx, _RULE_READY_BUDGET_S), "AutoAllowlist rule status COMPLETE")

    r53r.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=[_APPROVED])
    _poll(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=list_id)
          ["FirewallDomainList"]["Status"], lambda s: s == "COMPLETE",
          _wait_seconds(ctx, 120), "managed domain list status COMPLETE")

    by_list = {"FirewallRuleGroupId": group_id, "FirewallDomainListId": list_id}
    by_rule = {"FirewallRuleGroupId": group_id, "FirewallThreatProtectionId": ftp_id}

    allowed = _domain_names(r53r, **by_list)
    assert allowed == [_APPROVED + "."], f"managed-list view returned {allowed!r}"
    observed = _domain_names(r53r, **by_rule, QueryOptions={"DomainStatus": "OBSERVED"})
    assert observed == [], f"rule view of a group no VPC uses observed {observed!r}"

    code, msg = _refusal(
        lambda: r53r.list_firewall_rule_domains(**by_list, FirewallThreatProtectionId=ftp_id))
    assert code == "ValidationException", f"both selectors refused with {code!r} ({msg!r})"
    assert _without_trace(msg) == (
        "[RSLVR-02213] Provide exactly one of FirewallThreatProtectionId or FirewallDomainListId."
    ), f"both selectors refused with message {msg!r}"

    code, msg = _refusal(lambda: r53r.list_firewall_rule_domains(
        **by_list, QueryOptions={"DomainStatus": "OBSERVED"}))
    assert code == "ValidationException", f"managed-list query options refused with {code!r}"
    assert _without_trace(msg) == (
        "[RSLVR-02214] QueryOptions are only supported with FirewallThreatProtectionId"
        ' (an AutoAllowlist rule).'
    ), f"managed-list query options refused with message {msg!r}"

    after = _domain_names(r53r, **by_list)
    assert after == [_APPROVED + "."], f"managed-list view after the refusals returned {after!r}"

    r53r.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=ftp_id)
    _poll(lambda: _rule_status(r53r, group_id, ftp_id), lambda s: s == "absent",
          _wait_seconds(ctx, 120), "deleted rule absent from ListFirewallRules")
    code, msg = _refusal(lambda: r53r.list_firewall_rule_domains(**by_rule))
    assert code == "ResourceNotFoundException", f"deleted rule's view refused with {code!r}"
    assert group_id in msg and ftp_id in msg, f"deleted rule's message lacks the group or rule id:{msg!r}"
    template = _without_trace(msg).replace(group_id, "<group-id>").replace(ftp_id, "<rule-id>")
    assert template == (
        "[RSLVR-02004] Can’t locate the rule for the Firewall rule group ID:"
        ' "<group-id>" and Firewall threat protection ID "<rule-id>".'
    ), f"deleted rule's view refused with message template {template!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
