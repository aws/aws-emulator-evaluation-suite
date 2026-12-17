"""firewall-domain-list-replayed-create-keeps-the-domains-added-since."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-domain-list-replayed-create-keeps-the-domains-added-since"
GROUP = "idempotency"
SERVICES = ["route53resolver"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _domains(r53r, list_id: str) -> set[str]:
    found: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        found.update(page["Domains"])
    return found


def _ids_with_name(r53r, name: str) -> list[str]:
    ids = []
    for page in r53r.get_paginator("list_firewall_domain_lists").paginate():
        ids.extend(d["Id"] for d in page["FirewallDomainLists"] if d["Name"] == name)
    return sorted(ids)


def _settle(read, ready, what: str, budget_s: float):
    """Poll ``read()`` until ``ready(value)``; raise naming ``what`` when the budget ends first."""
    until = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateFirewallDomainList replayed with the first call's CreatorRequestId, after domains
    were added to the list, answers that same list and leaves its domains and count untouched.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-fdl-replay-")[:64]
    token = ctx.unique_name("sim2real-fdl-replay-req-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, (left - 60.0) / 3))

    made = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag_list)
    list_id = made["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda i=list_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"the create returned list id {list_id!r}"

    added = {f"alpha.{name.lower()}.example.com.", f"beta.{name.lower()}.example.com."}
    r53r.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=sorted(added))
    populated = _settle(
        lambda: r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"],
        lambda d: d["Status"] == "COMPLETE" and d["DomainCount"] == len(added),
        "the populated list", budget,
    )
    held = _settle(lambda: _domains(r53r, list_id), lambda s: s == added, "ListFirewallDomains", budget)
    assert held == added, f"the list holds {sorted(held)!r}, expected {sorted(added)!r}"

    replay = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag_list)
    replay_id = replay["FirewallDomainList"]["Id"]
    if replay_id != list_id:
        ctx.on_cleanup(
            _teardown(lambda i=replay_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                      "ResourceNotFoundException")
        )
    assert replay_id == list_id, f"the replay answered list {replay_id!r}, not the first list {list_id!r}"

    after = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
    assert after["DomainCount"] == len(added) and after["Status"] == "COMPLETE", (
        f"after the replay the list reads DomainCount={after['DomainCount']!r} "
        f"Status={after['Status']!r}, expected {len(added)} and 'COMPLETE'"
    )
    assert after["CreationTime"] == populated["CreationTime"], (
        f"the replay moved CreationTime from {populated['CreationTime']!r} to {after['CreationTime']!r}"
    )
    still = _domains(r53r, list_id)
    assert still == added, f"after the replay the list holds {sorted(still)!r}, expected {sorted(added)!r}"
    named = _ids_with_name(r53r, name)
    assert named == [list_id], f"{len(named)} list(s) carry the name after the replay, expected exactly the first"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
