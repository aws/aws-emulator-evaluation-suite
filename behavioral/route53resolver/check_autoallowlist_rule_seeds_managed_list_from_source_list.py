"""autoallowlist-rule-seeds-managed-list-from-source-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "autoallowlist-rule-seeds-managed-list-from-source-list"
GROUP = "autoallowlist"
SERVICES = ["route53resolver"]


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


# Removing an AutoAllowlist rule deletes its managed list and puts the rule group into
# UPDATING for a while; the group can only be deleted once that settles.
_TEARDOWN_S = 600


def _until(probe, what: str) -> None:
    """Poll ``probe`` until it returns True, within the teardown budget."""
    deadline = time.monotonic() + _TEARDOWN_S
    while not probe():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {_TEARDOWN_S}s")
        time.sleep(2)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_rule(r53r, group_id: str, threat_id: str, managed_id: str) -> None:
    """Delete the AutoAllowlist rule, then wait until its managed list is gone too."""
    _gone_ok(
        lambda: r53r.delete_firewall_rule(
            FirewallRuleGroupId=group_id, FirewallThreatProtectionId=threat_id
        ),
        "ResourceNotFoundException",
    )()
    _until(
        lambda: _absent(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)),
        "removal of the AutoAllowlist managed domain list",
    )


def _drop_group(r53r, group_id: str) -> None:
    """Delete the rule group once it has left UPDATING, and wait until it is gone."""

    def settled() -> bool:
        try:
            got = r53r.get_firewall_rule_group(FirewallRuleGroupId=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return got["FirewallRuleGroup"]["Status"] != "UPDATING"

    _until(settled, "the rule group leaving UPDATING")
    _gone_ok(
        lambda: r53r.delete_firewall_rule_group(FirewallRuleGroupId=group_id),
        "ResourceNotFoundException",
    )()
    _until(
        lambda: _absent(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=group_id)),
        "deletion of the rule group",
    )


def _settled(r53r, list_id: str) -> dict:
    """The domain list once it leaves IMPORTING/UPDATING."""
    deadline = time.monotonic() + 180
    while True:
        found = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if found["Status"] not in ("IMPORTING", "UPDATING"):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still {found['Status']!r} after 180s")
        time.sleep(2)


def _stored(r53r, list_id: str) -> set[str]:
    names: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        names.update(page["Domains"])
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AutoAllowlist rule created with ImportFromFirewallDomainListId copies the source list's
    domains into its managed list, which ends COMPLETE while the source list is unchanged.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_AutoAllowlistConfig.html
    """
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    token = ctx.unique_name("s").lower()[-12:]
    seeds = {f"*.seed-{token}.example.com", f"plain-{token}.example.net"}

    source_id = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-aalseed-src-req-"),
        Name=ctx.unique_name("sim2real-aalseed-src-")[:64],
        Tags=tag,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=source_id),
            "ResourceNotFoundException",
        )
    )
    r53r.update_firewall_domains(
        FirewallDomainListId=source_id, Operation="ADD", Domains=sorted(seeds)
    )
    source = _settled(r53r, source_id)
    assert source["Status"] == "COMPLETE", f"source list ended {source['Status']!r}"
    want = {d + "." for d in seeds}

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-aalseed-grp-req-"),
        Name=ctx.unique_name("sim2real-aalseed-grp-")[:64],
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda: _drop_group(r53r, group_id))

    rule = r53r.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-aalseed-rule-req-"),
        FirewallRuleGroupId=group_id,
        Priority=400,
        Action="ALLOW",
        Name=ctx.unique_name("sim2real-aalseed-rule-")[:64],
        FirewallRuleType={
            "AutoAllowlist": {
                "InitialDataTimeframeHours": 4,
                "ImportFromFirewallDomainListId": source_id,
            }
        },
    )["FirewallRule"]
    threat_id = rule.get("FirewallThreatProtectionId")
    managed_id = rule.get("FirewallRuleType", {}).get("AutoAllowlist", {}).get(
        "AutoAllowlistFirewallDomainListId"
    )
    assert isinstance(threat_id, str) and re.fullmatch(r"rslvr-ftp-[0-9a-f]{16}", threat_id), (
        f"the created AutoAllowlist rule carries FirewallThreatProtectionId {threat_id!r}"
    )
    assert isinstance(managed_id, str) and re.fullmatch(r"rslvr-fdl-[0-9a-f]+", managed_id), (
        f"the created AutoAllowlist rule carries AutoAllowlistFirewallDomainListId {managed_id!r}"
    )
    ctx.on_cleanup(lambda: _drop_rule(r53r, group_id, threat_id, managed_id))
    assert managed_id != source_id, "the managed list must be a new list, not the source list"

    managed = _settled(r53r, managed_id)
    assert managed["Status"] == "COMPLETE", (
        f"the seeded managed list ended {managed['Status']!r}: {managed.get('StatusMessage')!r}"
    )
    copied = _stored(r53r, managed_id)
    assert copied == want, f"the managed list holds {sorted(copied)!r}, want {sorted(want)!r}"
    assert managed["DomainCount"] == len(seeds), f"managed DomainCount {managed['DomainCount']!r}"

    still = _stored(r53r, source_id)
    assert still == want, f"the source list now holds {sorted(still)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
