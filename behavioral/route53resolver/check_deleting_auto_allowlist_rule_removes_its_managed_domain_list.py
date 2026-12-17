"""deleting-auto-allowlist-rule-removes-its-managed-domain-list."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleting-auto-allowlist-rule-removes-its-managed-domain-list'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_RULE_SETTLE_BUDGET_S = 600
_APPROVED = "approved-app.example.net"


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


def _list_lookup(r53r, list_id: str):
    """The managed list's status, or the (code, message) once the read is refused."""
    try:
        return r53r.get_firewall_domain_list(FirewallDomainListId=list_id)[
            "FirewallDomainList"]["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _listed_ids(r53r) -> set[str]:
    ids: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domain_lists").paginate():
        ids.update(d["Id"] for d in page["FirewallDomainLists"])
    return ids


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deleting an AutoAllowlist rule deletes the managed domain list it created: the list stops
    being listed, its read is not found and an update to it is refused.
    """
    r53r = ctx.client("route53resolver")

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-aal-del-grp-"),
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
        Name=ctx.unique_name("sim2real-aal-del-rule-"),
        Priority=500,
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

    r53r.update_firewall_domains(FirewallDomainListId=managed_id, Operation="ADD", Domains=[_APPROVED])
    _wait_for(lambda: _list_lookup(r53r, managed_id), lambda s: s == "COMPLETE",
              _limit(ctx, 120), "managed list COMPLETE")
    listed = _wait_for(lambda: _listed_ids(r53r), lambda ids: managed_id in ids,
                       _limit(ctx, 120), "managed list in ListFirewallDomainLists")
    assert managed_id in listed, "the managed list is not listed while its rule exists"

    r53r.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=ftp_id)

    gone = _wait_for(lambda: _list_lookup(r53r, managed_id), lambda s: isinstance(s, tuple),
                     _limit(ctx, 300), "managed list read refused after the rule delete")
    assert (gone[0], _strip_trace(gone[1])) == (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{managed_id}".',
    ), f"managed list read after the rule delete answered {gone!r}"

    still = _wait_for(lambda: _listed_ids(r53r), lambda ids: managed_id not in ids,
                      _limit(ctx, 120), "managed list gone from ListFirewallDomainLists")
    assert managed_id not in still, "the managed list is still listed after its rule was deleted"

    code, message = _refused(lambda: r53r.update_firewall_domains(
        FirewallDomainListId=managed_id, Operation="ADD", Domains=[_APPROVED]))
    assert (code, _strip_trace(message)) == (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can’t find the resource with ID "{managed_id}".',
    ), f"update of the removed managed list refused with {code!r}: {message!r}"

    rule_after = _wait_for(lambda: _rule_state(r53r, group_id, ftp_id), lambda s: s is None,
                           _limit(ctx, 120), "deleted rule gone from ListFirewallRules")
    assert rule_after is None, f"the deleted rule still lists with status {rule_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
