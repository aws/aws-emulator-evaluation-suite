"""auto-allowlist-managed-list-replace-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'auto-allowlist-managed-list-replace-rejected'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_RULE_SETTLE_BUDGET_S = 600
_FIRST = "first-entry.example.com"
_SECOND = "second-entry.example.com"


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _strip_trace(message: str) -> str:
    """Drop the quoted per-request trace id Route 53 Resolver appends to a refusal."""
    body, marker, trace = message.rpartition(' Trace Id: "')
    assert marker and trace.endswith('"') and len(trace) > 1, f"no trace id suffix in {message!r}"
    return body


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


def _entries(r53r, list_id: str) -> list[str]:
    found: list[str] = []
    for page in r53r.get_paginator("list_firewall_domains").paginate(
            FirewallDomainListId=list_id):
        found.extend(page["Domains"])
    return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """REPLACE is refused on an AutoAllowlist rule's managed domain list and leaves its entries as
    they were, while the same REPLACE on an ordinary domain list swaps that list's entries.
    """
    r53r = ctx.client("route53resolver")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-aal-repl-grp-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id {group_id!r}"
    ctx.on_cleanup(_ignoring_missing(
        lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))

    created = r53r.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Name=ctx.unique_name("sim2real-aal-repl-rule-"),
        Priority=400,
        Action="ALLOW",
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
    )["FirewallRule"]
    ftp_id = created["FirewallThreatProtectionId"]
    assert re.fullmatch(r"rslvr-ftp-[0-9a-f]+", ftp_id), f"threat protection id {ftp_id!r}"
    ctx.on_cleanup(_ignoring_missing(
        lambda g=group_id, f=ftp_id: r53r.delete_firewall_rule(
            FirewallRuleGroupId=g, FirewallThreatProtectionId=f),
        "ResourceNotFoundException",
    ))
    managed_id = created["FirewallRuleType"]["AutoAllowlist"]["AutoAllowlistFirewallDomainListId"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", managed_id), f"managed list id {managed_id!r}"

    plain_id = r53r.create_firewall_domain_list(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-aal-repl-plain-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(_ignoring_missing(
        lambda d=plain_id: r53r.delete_firewall_domain_list(FirewallDomainListId=d),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", plain_id), f"domain list id {plain_id!r}"

    _wait_for(lambda: _rule_state(r53r, group_id, ftp_id), lambda s: s == "COMPLETE",
              _limit(ctx, _RULE_SETTLE_BUDGET_S), "AutoAllowlist rule COMPLETE")

    def settled(list_id: str) -> None:
        _wait_for(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=list_id)[
            "FirewallDomainList"]["Status"], lambda s: s == "COMPLETE", _limit(ctx, 120),
            f"domain list {list_id} COMPLETE")

    for list_id in (managed_id, plain_id):
        r53r.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=[_FIRST])
        settled(list_id)

    code, message = _refused(lambda: r53r.update_firewall_domains(
        FirewallDomainListId=managed_id, Operation="REPLACE", Domains=[_SECOND]))
    assert (code, _strip_trace(message)) == (
        "ValidationException",
        "The REPLACE operation is not supported for AutoAllowlist domain lists.",
    ), f"REPLACE on the managed list refused with {code!r}: {message!r}"

    managed_entries = _entries(r53r, managed_id)
    assert managed_entries == [_FIRST + "."], (
        f"the refused REPLACE changed the managed list to {managed_entries!r}"
    )

    r53r.update_firewall_domains(FirewallDomainListId=plain_id, Operation="REPLACE", Domains=[_SECOND])
    settled(plain_id)
    plain_entries = _wait_for(lambda: _entries(r53r, plain_id),
                              lambda names: names == [_SECOND + "."], _limit(ctx, 120),
                              "ordinary list holding only the replacement")
    assert plain_entries == [_SECOND + "."], f"ordinary list after REPLACE is {plain_entries!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
