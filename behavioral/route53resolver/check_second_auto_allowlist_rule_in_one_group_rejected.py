"""second-auto-allowlist-rule-in-one-group-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-auto-allowlist-rule-in-one-group-rejected"
GROUP = "dns-firewall"
SERVICES = ["route53resolver"]

# An AutoAllowlist rule reads its look-back window before it reaches COMPLETE.
_COMPLETE_TIMEOUT_S = 900.0
_GONE_TIMEOUT_S = 180.0


def _undo(fn, *not_found: str):
    """A teardown calling ``fn``; any error but the given not-found codes propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _strip_trace(text: str) -> str:
    """The message before its ` Trace Id: "..."` suffix, which differs per request."""
    head, marker, tail = text.partition(' Trace Id: "')
    assert marker and tail.endswith('"') and len(tail) > 1, f"message has no trace id: {text!r}"
    return head


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(10.0, min(seconds, left - 120.0))


def _wait_for(probe, accept, seconds: float, what: str):
    """Probe at most 2 s apart until ``accept`` holds; time out with the last answer."""
    end = time.monotonic() + seconds
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still unmet after {seconds:.0f}s, last {seen!r}")
        time.sleep(2)


def _rules(rsv, group_id: str) -> dict[str, dict]:
    """The group's rules keyed by threat protection id, every page read."""
    found: dict[str, dict] = {}
    for page in rsv.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        for rule in page.get("FirewallRules", []):
            found[rule.get("FirewallThreatProtectionId", "")] = rule
    return found


def _allowlist_rule(ctx, rsv, group_id: str, name: str, priority: int) -> str:
    """Create an AutoAllowlist rule, register its deletion and return its threat protection id."""
    rule = rsv.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Name=name,
        Priority=priority,
        Action="ALLOW",
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
    )["FirewallRule"]
    ftp_id = rule.get("FirewallThreatProtectionId", "")
    ctx.on_cleanup(_undo(
        lambda g=group_id, f=ftp_id: rsv.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallThreatProtectionId=f),
        "ResourceNotFoundException"))
    assert ftp_id.startswith("rslvr-ftp-"), f"AutoAllowlist rule {name!r} got id {ftp_id!r}"
    return ftp_id


def _settle_and_delete(ctx, rsv, group_id: str, ftp_id: str) -> None:
    _wait_for(lambda: _rules(rsv, group_id).get(ftp_id, {}).get("Status"),
              lambda s: s == "COMPLETE", _cap(ctx, _COMPLETE_TIMEOUT_S),
              f"rule {ftp_id} status COMPLETE")
    rsv.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=ftp_id)
    _wait_for(lambda: ftp_id in _rules(rsv, group_id), lambda present: not present,
              _cap(ctx, _GONE_TIMEOUT_S), f"rule {ftp_id} gone from ListFirewallRules")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule group holds one AutoAllowlist rule: a second one is refused with ValidationException
    and not listed, and once the first is deleted the identical create succeeds.
    """
    rsv = ctx.client("route53resolver")
    group_id = rsv.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-behav-aal2-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_undo(
        lambda g=group_id: rsv.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException"))

    first = _allowlist_rule(ctx, rsv, group_id, ctx.unique_name("sim2real-behav-aal2-a-"), 100)

    second_name = ctx.unique_name("sim2real-behav-aal2-b-")
    second_request = {
        "FirewallRuleGroupId": group_id,
        "Name": second_name,
        "Priority": 300,
        "Action": "ALLOW",
        "FirewallRuleType": {"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
    }
    try:
        accepted = rsv.create_firewall_rule(CreatorRequestId=str(uuid.uuid4()), **second_request)
    except ClientError as exc:
        refusal = (exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", ""))
    else:
        extra = accepted["FirewallRule"].get("FirewallThreatProtectionId", "")
        ctx.on_cleanup(_undo(
            lambda g=group_id, f=extra: rsv.delete_firewall_rule(
                FirewallRuleGroupId=g, FirewallThreatProtectionId=f),
            "ResourceNotFoundException"))
        raise AssertionError(f"a second AutoAllowlist rule was accepted: {accepted!r}")
    assert (refusal[0], _strip_trace(refusal[1])) == (
        "ValidationException",
        "Only one auto-allowlist rule is permitted per firewall rule group.",
    ), (
        f"second AutoAllowlist rule refused with {refusal!r}")

    listed = _rules(rsv, group_id)
    assert set(listed) == {first}, f"group lists rules {sorted(listed)!r} after the refusal"
    names = {r.get("Name") for r in listed.values()}
    assert second_name not in names, f"refused rule {second_name!r} is listed"

    _settle_and_delete(ctx, rsv, group_id, first)

    # The identical create succeeds once the group holds no AutoAllowlist rule.
    again = rsv.create_firewall_rule(CreatorRequestId=str(uuid.uuid4()), **second_request)
    again_id = again["FirewallRule"].get("FirewallThreatProtectionId", "")
    ctx.on_cleanup(_undo(
        lambda g=group_id, f=again_id: rsv.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallThreatProtectionId=f),
        "ResourceNotFoundException"))
    now = _wait_for(lambda: _rules(rsv, group_id), lambda r: again_id in r,
                    _cap(ctx, 60), "re-created rule listed")
    assert now[again_id].get("Name") == second_name and set(now) == {again_id}, (
        f"group lists {[(k, v.get('Name')) for k, v in now.items()]!r} after the re-create")
    _settle_and_delete(ctx, rsv, group_id, again_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
