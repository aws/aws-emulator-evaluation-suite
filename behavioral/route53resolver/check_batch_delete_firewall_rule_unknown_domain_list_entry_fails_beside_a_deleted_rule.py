"""batch-delete-firewall-rule-unknown-domain-list-entry-fails-beside-a-deleted-rule."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-firewall-rule-unknown-domain-list-entry-fails-beside-a-deleted-rule"
GROUP = "batch"
SERVICES = ["route53resolver"]

_GROUP_ID = re.compile(r"rslvr-frg-[0-9a-f]+")
_LIST_ID = re.compile(r"rslvr-fdl-[0-9a-f]+")
# Well-formed but never created: no domain list in any account carries it.
_UNKNOWN_LIST = "rslvr-fdl-000000000000000f"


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


def _rule_lists(rsv, group_id: str) -> list[str]:
    ids = []
    for page in rsv.get_paginator("list_firewall_rules").paginate(FirewallRuleGroupId=group_id):
        ids.extend(r["FirewallDomainListId"] for r in page["FirewallRules"])
    return sorted(ids)


def _until_rule_lists(rsv, group_id: str, want: list[str]) -> None:
    deadline = time.monotonic() + 60
    while True:
        got = _rule_lists(rsv, group_id)
        if got == want:
            return
        assert time.monotonic() < deadline, (
            f"the group's rules stayed on {len(got)} domain list(s), expected {len(want)}"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchDeleteFirewallRule partially succeeds: an entry naming a domain list that does not exist
    comes back in DeleteErrors with its code and message while the valid entry's rule is deleted.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_BatchDeleteFirewallRule.html
    """
    rsv = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    dl = rsv.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-bdel-dl-req-"),
        Name=ctx.unique_name("sim2real-bdel-dl-"),
        Tags=tag,
    )["FirewallDomainList"]
    dl_id = dl["Id"]
    ctx.on_cleanup(_teardown(
        lambda: rsv.delete_firewall_domain_list(FirewallDomainListId=dl_id),
        "ResourceNotFoundException",
    ))
    assert _LIST_ID.fullmatch(dl_id), f"domain list id has an unexpected form: {dl_id!r}"

    grp = rsv.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-bdel-frg-req-"),
        Name=ctx.unique_name("sim2real-bdel-frg-"),
        Tags=tag,
    )["FirewallRuleGroup"]
    group_id = grp["Id"]
    ctx.on_cleanup(_teardown(
        lambda: rsv.delete_firewall_rule_group(FirewallRuleGroupId=group_id),
        "ResourceNotFoundException",
    ))
    assert _GROUP_ID.fullmatch(group_id), f"rule group id has an unexpected form: {group_id!r}"

    rsv.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-bdel-rule-req-"),
        FirewallRuleGroupId=group_id,
        FirewallDomainListId=dl_id,
        Priority=100,
        Action="ALERT",
        Name=ctx.unique_name("sim2real-bdel-rule-"),
    )
    ctx.on_cleanup(_teardown(
        lambda: rsv.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallDomainListId=dl_id),
        "ResourceNotFoundException",
    ))
    _until_rule_lists(rsv, group_id, [dl_id])

    resp = rsv.batch_delete_firewall_rule(DeleteFirewallRuleEntries=[
        {"FirewallRuleGroupId": group_id, "FirewallDomainListId": dl_id},
        {"FirewallRuleGroupId": group_id, "FirewallDomainListId": _UNKNOWN_LIST},
    ])
    deleted = [
        (r.get("FirewallRuleGroupId"), r.get("FirewallDomainListId"))
        for r in resp.get("DeletedFirewallRules", [])
    ]
    assert deleted == [(group_id, dl_id)], (
        f"DeletedFirewallRules held {len(deleted)} rule(s); expected only the valid entry's rule"
    )
    errors = resp.get("DeleteErrors", [])
    assert len(errors) == 1, f"expected one DeleteErrors entry, got {errors!r}"
    err = errors[0]
    echoed = err.get("FirewallRule", {})
    assert (echoed.get("FirewallRuleGroupId"), echoed.get("FirewallDomainListId")) == (
        group_id, _UNKNOWN_LIST
    ), f"the error entry echoed {echoed!r}, not the entry naming the unknown domain list"
    got = (err.get("Code"), err.get("Message"))
    assert got == (
        "ResourceNotFoundException",
        "[RSLVR-02004] Can’t locate the rule for the Firewall rule group ID: "
        f'"{group_id}" and Firewall domain list ID "{_UNKNOWN_LIST}".',
    ), f"the failed entry reported {got!r}"

    # The valid entry's rule is gone from the group, not merely reported deleted.
    _until_rule_lists(rsv, group_id, [])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
