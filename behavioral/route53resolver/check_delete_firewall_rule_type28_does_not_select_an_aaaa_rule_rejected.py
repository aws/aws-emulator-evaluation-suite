"""delete-firewall-rule-type28-does-not-select-an-aaaa-rule-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-firewall-rule-type28-does-not-select-an-aaaa-rule-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]

_GROUP_ID = re.compile(r"rslvr-frg-[0-9a-f]+")
_LIST_ID = re.compile(r"rslvr-fdl-[0-9a-f]+")
_TRACE = re.compile(r'"[^"]+"')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failure(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _qtypes(rsv, group_id: str) -> list[str]:
    rules = []
    for page in rsv.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        rules.extend(page["FirewallRules"])
    return sorted(r.get("Qtype", "") for r in rules)


def _until_qtypes(rsv, group_id: str, want: list[str]) -> None:
    deadline = time.monotonic() + 60
    while True:
        got = _qtypes(rsv, group_id)
        if got == want:
            return
        assert time.monotonic() < deadline, f"rule group Qtypes stayed {got!r}, expected {want!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFirewallRule matches Qtype as the rule stores it: TYPE28 does not select a rule created
    as AAAA and is refused ResourceNotFoundException, while TYPE65534 and AAAA each delete their own.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_DeleteFirewallRule.html
    """
    rsv = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    dl = rsv.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-q28-dl-req-"),
        Name=ctx.unique_name("sim2real-q28-dl-"),
        Tags=tag,
    )["FirewallDomainList"]
    dl_id = dl["Id"]
    ctx.on_cleanup(_teardown(
        lambda: rsv.delete_firewall_domain_list(FirewallDomainListId=dl_id),
        "ResourceNotFoundException",
    ))
    assert _LIST_ID.fullmatch(dl_id), f"domain list id has an unexpected form: {dl_id!r}"
    rsv.update_firewall_domains(
        FirewallDomainListId=dl_id, Operation="ADD", Domains=["aaaa-only.example.com"]
    )

    grp = rsv.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-q28-frg-req-"),
        Name=ctx.unique_name("sim2real-q28-frg-"),
        Tags=tag,
    )["FirewallRuleGroup"]
    group_id = grp["Id"]
    ctx.on_cleanup(_teardown(
        lambda: rsv.delete_firewall_rule_group(FirewallRuleGroupId=group_id),
        "ResourceNotFoundException",
    ))
    assert _GROUP_ID.fullmatch(group_id), f"rule group id has an unexpected form: {group_id!r}"

    for priority, qtype in ((110, "AAAA"), (220, "TYPE65534")):
        rule = rsv.create_firewall_rule(
            CreatorRequestId=ctx.unique_name("sim2real-q28-rule-req-"),
            FirewallRuleGroupId=group_id,
            FirewallDomainListId=dl_id,
            Priority=priority,
            Action="BLOCK",
            BlockResponse="NXDOMAIN",
            Name=ctx.unique_name("sim2real-q28-rule-"),
            Qtype=qtype,
        )["FirewallRule"]
        ctx.on_cleanup(_teardown(
            lambda q=qtype: rsv.delete_firewall_rule(
                FirewallRuleGroupId=group_id, FirewallDomainListId=dl_id, Qtype=q
            ),
            "ResourceNotFoundException",
        ))
        assert rule.get("Qtype") == qtype, (
            f"rule created with Qtype {qtype!r} reads back {rule.get('Qtype')!r}"
        )
    _until_qtypes(rsv, group_id, ["AAAA", "TYPE65534"])

    code, msg = _failure(lambda: rsv.delete_firewall_rule(
        FirewallRuleGroupId=group_id, FirewallDomainListId=dl_id, Qtype="TYPE28"
    ))
    # The message closes with a per-request trace id that no call returns separately.
    body, _, trace = msg.partition(" Trace Id: ")
    assert (code, body) == (
        "ResourceNotFoundException",
        "[RSLVR-02004] Can’t locate the rule for the Firewall rule group ID: "
        f'"{group_id}" and Firewall domain list ID "{dl_id}".',
    ), f"deleting with Qtype TYPE28 answered {(code, msg)!r}"
    assert _TRACE.fullmatch(trace), f"the refusal's trace id suffix has an unexpected form: {trace!r}"
    after_refusal = _qtypes(rsv, group_id)
    assert after_refusal == ["AAAA", "TYPE65534"], (
        f"the refused TYPE28 delete left the group with Qtypes {after_refusal!r}"
    )

    deleted = rsv.delete_firewall_rule(
        FirewallRuleGroupId=group_id, FirewallDomainListId=dl_id, Qtype="TYPE65534"
    )["FirewallRule"]
    assert (deleted.get("Qtype"), deleted.get("Priority")) == ("TYPE65534", 220), (
        f"the TYPE65534 delete returned Qtype {deleted.get('Qtype')!r}, "
        f"priority {deleted.get('Priority')!r}"
    )
    _until_qtypes(rsv, group_id, ["AAAA"])

    named = rsv.delete_firewall_rule(
        FirewallRuleGroupId=group_id, FirewallDomainListId=dl_id, Qtype="AAAA"
    )["FirewallRule"]
    assert (named.get("Qtype"), named.get("Priority")) == ("AAAA", 110), (
        f"the AAAA delete returned Qtype {named.get('Qtype')!r}, priority {named.get('Priority')!r}"
    )
    _until_qtypes(rsv, group_id, [])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
