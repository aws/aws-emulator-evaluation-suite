"""autoallowlist-managed-list-names-owning-rule."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "autoallowlist-managed-list-names-owning-rule"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFirewallDomainList on an AutoAllowlist rule's managed list returns the owning rule
    group id and threat protection id; a customer list returns neither, and ListFirewallRuleDomains
    takes that id while refusing one no rule in the group carries.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_GetFirewallDomainList.html
    """
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-aal-grp-req-"),
        Name=ctx.unique_name("sim2real-aal-grp-")[:64],
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda: _drop_group(r53r, group_id))

    own_list_id = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-aal-own-req-"),
        Name=ctx.unique_name("sim2real-aal-own-")[:64],
        Tags=tag,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=own_list_id),
            "ResourceNotFoundException",
        )
    )

    rule_name = ctx.unique_name("sim2real-aal-rule-")[:64]
    rule = r53r.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-aal-rule-req-"),
        FirewallRuleGroupId=group_id,
        Priority=100,
        Action="ALLOW",
        Name=rule_name,
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 1}},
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

    managed = r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)
    listed = managed["FirewallDomainList"]
    assert listed["Id"] == managed_id, f"managed list read returned id shape {len(listed['Id'])}"
    assert listed.get("ManagedListType") == "AUTOALLOWLIST", (
        f"managed list ManagedListType is {listed.get('ManagedListType')!r}"
    )
    want_name = f"AutoAllowlist - {rule_name}"[:64]
    assert listed["Name"] == want_name, f"managed list is named {listed['Name']!r}, want {want_name!r}"
    assert managed.get("FirewallRuleGroupId") == group_id, (
        f"managed list FirewallRuleGroupId is {managed.get('FirewallRuleGroupId')!r}, "
        f"want the rule's group"
    )
    assert managed.get("FirewallThreatProtectionId") == threat_id, (
        f"managed list FirewallThreatProtectionId is {managed.get('FirewallThreatProtectionId')!r}, "
        f"want the rule's threat protection id"
    )

    own = r53r.get_firewall_domain_list(FirewallDomainListId=own_list_id)
    extra = sorted(k for k in ("FirewallRuleGroupId", "FirewallThreatProtectionId") if k in own)
    assert extra == [], f"a customer domain list read carried {extra!r}"
    assert own["FirewallDomainList"].get("ManagedListType") != "AUTOALLOWLIST", (
        f"customer list ManagedListType is {own['FirewallDomainList'].get('ManagedListType')!r}"
    )

    # No VPC uses the group, so the rule has observed nothing yet.
    reviewed = r53r.list_firewall_rule_domains(
        FirewallRuleGroupId=group_id, FirewallThreatProtectionId=threat_id
    )
    assert reviewed.get("Domains") == [], (
        f"ListFirewallRuleDomains with the returned threat protection id answered {reviewed!r}"
    )

    # The same read with a threat protection id no rule in the group carries is refused.
    unknown_id = "rslvr-ftp-" + "0" * 16
    try:
        stray = r53r.list_firewall_rule_domains(
            FirewallRuleGroupId=group_id, FirewallThreatProtectionId=unknown_id
        )
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        code = exc.response["Error"]["Code"]
        msg = exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"ListFirewallRuleDomains accepted an unknown threat protection id: {stray!r}")
    # The message ends in a per-request trace id, cut off before the exact comparison.
    body, sep, trace = msg.rpartition(' Trace Id: "')
    assert sep and re.fullmatch(r'[^"]+"', trace), f"the refusal message is {msg!r}"
    assert (status, code, body) == (
        400,
        "ResourceNotFoundException",
        f'[RSLVR-02004] Can’t locate the rule for the Firewall rule group ID: "{group_id}" '
        f'and Firewall threat protection ID "{unknown_id}".',
    ), f"an unknown threat protection id was refused with {status} {code} {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
