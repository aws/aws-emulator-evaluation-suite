"""list-firewall-rule-groups-item-matches-get-firewall-rule-group."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-rule-groups-item-matches-get-firewall-rule-group"
GROUP = "firewall-rule-group"
SERVICES = ["route53resolver"]

_MARK = [{"Key": "sim2real", "Value": "firewall-rule-group-views"}]
_SHARED_FIELDS = ("Arn", "CreatorRequestId", "Id", "Name", "OwnerId", "ShareStatus")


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


def _listed(r53, group_id: str):
    for page in r53.get_paginator("list_firewall_rule_groups").paginate():
        for item in page["FirewallRuleGroups"]:
            if item["Id"] == group_id:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule group's ListFirewallRuleGroups entry and its GetFirewallRuleGroup answer agree on the
    ARN, request id, id, name, owner and share status, which hold the values the caller set.
    """
    r53 = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-views-frg-")
    request_id = ctx.unique_name("sim2real-views-crid-")
    group_id = r53.create_firewall_rule_group(
        CreatorRequestId=request_id, Name=name, Tags=_MARK
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda g=group_id: r53.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id has shape {group_id!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30))
    deadline = time.monotonic() + budget
    item = _listed(r53, group_id)
    while item is None:
        if time.monotonic() > deadline:
            raise AssertionError(f"the new rule group was not listed after {budget}s")
        time.sleep(1)
        item = _listed(r53, group_id)

    got = r53.get_firewall_rule_group(FirewallRuleGroupId=group_id)["FirewallRuleGroup"]

    differing = {f: (item.get(f), got.get(f)) for f in _SHARED_FIELDS if item.get(f) != got.get(f)}
    assert not differing, f"list entry and get answer differ as (list, get): {differing!r}"

    arn_form = rf"arn:aws[\w-]*:route53resolver:{re.escape(ctx.region)}:{ctx.account}:firewall-rule-group/{re.escape(group_id)}"
    assert re.fullmatch(arn_form, got["Arn"]), f"rule group ARN has shape {got['Arn']!r}"
    assert (got["Name"], got["CreatorRequestId"]) == (name, request_id), (
        f"the group reads as {got['Name']!r}/{got['CreatorRequestId']!r}, sent {name!r}/{request_id!r}"
    )
    assert got["OwnerId"] == ctx.account, "the group's OwnerId is not the caller's account"
    assert got["ShareStatus"] == "NOT_SHARED", (
        f"an unshared group reads ShareStatus {got['ShareStatus']!r}, expected 'NOT_SHARED'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
