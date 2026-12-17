"""firewall-domain-list-creator-request-id-replay-creates-no-second-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-domain-list-creator-request-id-replay-creates-no-second-list"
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


def _lists_named(r53r, name: str) -> list[dict]:
    pages = r53r.get_paginator("list_firewall_domain_lists").paginate()
    return [d for page in pages for d in page["FirewallDomainLists"] if d["Name"] == name]


def _settled_ids(r53r, name: str, want: int, budget_s: float) -> list[str]:
    """Ids of the lists carrying ``name``, read until ``want`` are visible or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = sorted(d["Id"] for d in _lists_named(r53r, name))
        if len(ids) >= want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateFirewallDomainList with the same CreatorRequestId answers the first list
    and adds none; a fresh CreatorRequestId with the same name does create a second list.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-behav-fdl-idem-")[:64]
    token = ctx.unique_name("sim2real-token-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    first = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag_list)
    first_id = first["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=first_id),
            "ResourceNotFoundException",
        )
    )
    assert first_id.startswith("rslvr-fdl-"), f"first create returned id {first_id!r}"

    replay = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag_list)
    replay_id = replay["FirewallDomainList"]["Id"]
    if replay_id != first_id:
        ctx.on_cleanup(
            _teardown(
                lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=replay_id),
                "ResourceNotFoundException",
            )
        )
    assert replay_id == first_id, (
        f"the replayed request answered list {replay_id!r}, not the first list {first_id!r}"
    )
    assert replay["FirewallDomainList"]["CreatorRequestId"] == token, (
        f"the replay answered CreatorRequestId "
        f"{replay['FirewallDomainList']['CreatorRequestId']!r}, expected {token!r}"
    )
    assert replay["FirewallDomainList"]["Name"] == name, (
        f"the replay answered name {replay['FirewallDomainList']['Name']!r}, expected {name!r}"
    )

    other = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-token-b-"), Name=name, Tags=tag_list
    )
    other_id = other["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=other_id),
            "ResourceNotFoundException",
        )
    )
    assert other_id != first_id, (
        f"a new CreatorRequestId answered the existing list {first_id!r} instead of a new one"
    )

    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    listed = _settled_ids(r53r, name, 2, cap)
    assert listed == sorted([first_id, other_id]), (
        f"lists named {name!r} are {listed!r}; expected exactly the first list {first_id!r} "
        f"and the one made with a new CreatorRequestId {other_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
