"""list-firewall-domain-lists-item-matches-get-firewall-domain-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-domain-lists-item-matches-get-firewall-domain-list"
GROUP = "firewall-domain-list"
SERVICES = ["route53resolver"]

_MARK = [{"Key": "sim2real", "Value": "firewall-domain-list-views"}]
_LIST_FIELDS = ("Arn", "Category", "CreatorRequestId", "Id", "ManagedListType", "ManagedOwnerName",
                "Name", "Status")
_TOP_FIELDS = ("FirewallRuleGroupId", "FirewallThreatProtectionId")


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


def _listed(r53, list_id: str):
    for page in r53.get_paginator("list_firewall_domain_lists").paginate():
        for item in page["FirewallDomainLists"]:
            if item["Id"] == list_id:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A customer domain list's ListFirewallDomainLists entry and its GetFirewallDomainList answer
    agree on every field the entry carries: the caller's name and request id, no managed owner.
    """
    r53 = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-views-fdl-")
    request_id = ctx.unique_name("sim2real-views-crid-")
    list_id = r53.create_firewall_domain_list(
        CreatorRequestId=request_id, Name=name, Tags=_MARK
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda d=list_id: r53.delete_firewall_domain_list(FirewallDomainListId=d),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id has shape {list_id!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30))
    deadline = time.monotonic() + budget
    item = _listed(r53, list_id)
    while item is None:
        if time.monotonic() > deadline:
            raise AssertionError(f"the new domain list was not listed after {budget}s")
        time.sleep(1)
        item = _listed(r53, list_id)

    answer = r53.get_firewall_domain_list(FirewallDomainListId=list_id)
    got = answer["FirewallDomainList"]

    core = {"Arn", "CreatorRequestId", "Id", "Name"}
    assert core <= set(item), f"the list entry carries {sorted(item)!r}, missing {sorted(core - set(item))!r}"
    differing = {f: (item[f], got.get(f)) for f in _LIST_FIELDS if f in item and item[f] != got.get(f)}
    differing.update(
        {f: (item[f], answer.get(f)) for f in _TOP_FIELDS if f in item and item[f] != answer.get(f)}
    )
    assert not differing, f"list entry and get answer differ as (list, get): {differing!r}"

    arn_form = rf"arn:aws[\w-]*:route53resolver:{re.escape(ctx.region)}:{ctx.account}:firewall-domain-list/{re.escape(list_id)}"
    assert re.fullmatch(arn_form, got["Arn"]), f"domain list ARN has shape {got['Arn']!r}"
    assert (got["Name"], got["CreatorRequestId"], got["Status"]) == (name, request_id, "COMPLETE"), (
        f"the list reads as {got['Name']!r}/{got['CreatorRequestId']!r}/{got['Status']!r}, "
        f"sent {name!r}/{request_id!r} and expected COMPLETE"
    )
    managed = {f: item.get(f) for f in ("ManagedOwnerName", "ManagedListType") if f in item}
    assert not managed, f"a customer-created list carries managed-list fields {managed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
