"""update-firewall-domains-replace-on-autoallowlist-list-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-firewall-domains-replace-on-autoallowlist-list-rejected"
GROUP = "aal-rejections"
SERVICES = ["route53resolver"]
_TRACE = re.compile(r' Trace Id: "[^"]*"$')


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


def _without_trace(message: str) -> str:
    """The message without the per-request Trace Id suffix AWS appends."""
    cut = _TRACE.search(message)
    assert cut, f"expected a Trace Id suffix on the message, got {message!r}"
    return message[: cut.start()]


def _refused(fn) -> tuple[str, str]:
    """``(code, message without its Trace Id)`` of the error ``fn`` raises; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _without_trace(err.get("Message", ""))
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _settled(r53r, list_id: str) -> dict:
    """The domain list once it leaves IMPORTING/UPDATING."""
    deadline = time.monotonic() + 120
    while True:
        found = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if found["Status"] not in ("IMPORTING", "UPDATING"):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still {found['Status']!r} after 120s")
        time.sleep(2)


def _stored(r53r, list_id: str) -> set[str]:
    names: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        names.update(page["Domains"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFirewallDomains REPLACE on an AutoAllowlist rule's managed list is refused and the
    list keeps the domain an ADD approved; ADD on the same list is the accepted neighbour.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_UpdateFirewallDomains.html
    """
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    token = ctx.unique_name("r").lower()[-12:]

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-aalrep-grp-req-"),
        Name=ctx.unique_name("sim2real-aalrep-grp-")[:64],
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda: _drop_group(r53r, group_id))

    rule = r53r.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-aalrep-rule-req-"),
        FirewallRuleGroupId=group_id,
        Priority=200,
        Action="ALLOW",
        Name=ctx.unique_name("sim2real-aalrep-rule-")[:64],
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 2}},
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
    _settled(r53r, managed_id)

    approved = f"approved-{token}.example.com"
    r53r.update_firewall_domains(
        FirewallDomainListId=managed_id, Operation="ADD", Domains=[approved]
    )
    _settled(r53r, managed_id)
    before = _stored(r53r, managed_id)
    assert before == {approved + "."}, f"after ADD the managed list holds {sorted(before)!r}"

    code, message = _refused(
        lambda: r53r.update_firewall_domains(
            FirewallDomainListId=managed_id,
            Operation="REPLACE",
            Domains=[f"replacement-{token}.example.com"],
        )
    )
    assert code == "ValidationException", f"REPLACE on the managed list answered {code!r}: {message!r}"
    assert message == "The REPLACE operation is not supported for AutoAllowlist domain lists.", (
        f"REPLACE refusal message was {message!r}"
    )

    after = _settled(r53r, managed_id)
    assert after["Status"] == "COMPLETE", f"managed list ended {after['Status']!r} after the refusal"
    kept = _stored(r53r, managed_id)
    assert kept == {approved + "."}, f"after the refused REPLACE the managed list holds {sorted(kept)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
