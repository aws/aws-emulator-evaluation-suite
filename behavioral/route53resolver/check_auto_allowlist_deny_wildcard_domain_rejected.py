"""auto-allowlist-deny-wildcard-domain-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'auto-allowlist-deny-wildcard-domain-rejected'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_RULE_SETTLE_BUDGET_S = 600
_WILDCARD = "*.batch.example.net"
_HOST = "node.batch.example.net"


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


def _allowlist(r53r, group_id: str, list_id: str) -> list[str]:
    found: list[str] = []
    request = {"FirewallRuleGroupId": group_id, "FirewallDomainListId": list_id}
    while True:
        page = r53r.list_firewall_rule_domains(**request)
        found.extend(d["DomainName"] for d in page["Domains"])
        if not page.get("NextToken"):
            return sorted(found)
        request["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DENY on an AutoAllowlist managed list takes fully qualified names only: a wildcard is refused
    and stays on the list, while ADD accepts it and DENY accepts the qualified name beside it.
    """
    r53r = ctx.client("route53resolver")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-aal-wild-grp-"),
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
        Name=ctx.unique_name("sim2real-aal-wild-rule-"),
        Priority=300,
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

    _wait_for(lambda: _rule_state(r53r, group_id, ftp_id), lambda s: s == "COMPLETE",
              _limit(ctx, _RULE_SETTLE_BUDGET_S), "AutoAllowlist rule COMPLETE")

    def list_status():
        return r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)[
            "FirewallDomainList"]["Status"]

    r53r.update_firewall_domains(
        FirewallDomainListId=managed_id, Operation="ADD", Domains=[_WILDCARD, _HOST])
    _wait_for(list_status, lambda s: s == "COMPLETE", _limit(ctx, 120), "managed list COMPLETE")
    before = _allowlist(r53r, group_id, managed_id)
    assert before == sorted([_WILDCARD + ".", _HOST + "."]), f"allowlist after ADD is {before!r}"

    code, message = _refused(lambda: r53r.update_firewall_domains(
        FirewallDomainListId=managed_id, Operation="DENY", Domains=[_WILDCARD]))
    assert (code, _strip_trace(message)) == (
        "ValidationException",
        "[RSLVR-02404] The DENY operation only accepts fully qualified domain names (no wildcards)"
        f" for AutoAllowlist domain lists: {_WILDCARD}.",
    ), f"wildcard DENY refused with {code!r}: {message!r}"

    kept = _allowlist(r53r, group_id, managed_id)
    assert _WILDCARD + "." in kept, f"the refused DENY removed the wildcard; allowlist is {kept!r}"

    r53r.update_firewall_domains(FirewallDomainListId=managed_id, Operation="DENY", Domains=[_HOST])
    _wait_for(list_status, lambda s: s == "COMPLETE", _limit(ctx, 120), "managed list COMPLETE")
    after = _wait_for(lambda: _allowlist(r53r, group_id, managed_id),
                      lambda names: _HOST + "." not in names, _limit(ctx, 120),
                      "qualified name denied off the allowlist")
    assert after == [_WILDCARD + "."], f"allowlist after the qualified DENY is {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
