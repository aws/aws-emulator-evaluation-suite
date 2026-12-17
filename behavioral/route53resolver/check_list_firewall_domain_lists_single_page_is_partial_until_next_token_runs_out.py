"""list-firewall-domain-lists-single-page-is-partial-until-next-token-runs-out."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-domain-lists-single-page-is-partial-until-next-token-runs-out"
GROUP = "pagination"
SERVICES = ["route53resolver"]

_LIST_ID = re.compile(r"rslvr-fdl-[0-9a-f]+")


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


def _walk(rsv, page_size: int, own: set[str], deadline: float) -> list[dict]:
    """Pages of ListFirewallDomainLists at ``page_size``, following NextToken until every id in
    ``own`` has been listed or the token runs out, so the account's other lists never decide it."""
    pages: list[dict] = []
    seen: set[str] = set()
    token = None
    while True:
        kwargs = {"MaxResults": page_size}
        if token is not None:
            kwargs["NextToken"] = token
        resp = rsv.list_firewall_domain_lists(**kwargs)
        pages.append(resp)
        seen.update(item["Id"] for item in resp["FirewallDomainLists"])
        token = resp.get("NextToken")
        if not token or own <= seen:
            return pages
        assert time.monotonic() < deadline, (
            f"after {len(pages)} pages NextToken still led on without reaching every created list"
        )


def _ids(pages: list[dict]) -> list[str]:
    return [item["Id"] for page in pages for item in page["FirewallDomainLists"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxResults=1 one ListFirewallDomainLists call returns one list and a NextToken; only
    following the token page by page reaches every list this run created, each under its own name.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListFirewallDomainLists.html
    """
    rsv = ctx.client("route53resolver")
    created: dict[str, str] = {}
    for n in range(3):
        name = ctx.unique_name(f"sim2real-fdl-page{n}-")
        dl = rsv.create_firewall_domain_list(
            CreatorRequestId=ctx.unique_name(f"sim2real-fdl-page{n}-req-"),
            Name=name,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["FirewallDomainList"]
        ctx.on_cleanup(_teardown(
            lambda i=dl["Id"]: rsv.delete_firewall_domain_list(FirewallDomainListId=i),
            "ResourceNotFoundException",
        ))
        assert _LIST_ID.fullmatch(dl["Id"]), f"domain list id has an unexpected form: {dl['Id']!r}"
        created[dl["Id"]] = name
    own = set(created)

    # A new list may take a moment to show in the listing; walk again until all three are there.
    deadline = time.monotonic() + 60
    walk_deadline = time.monotonic() + min(300, (ctx.time_left() or 600.0) / 2)
    while True:
        pages = _walk(rsv, 1, own, walk_deadline)
        seen = set(_ids(pages))
        if own <= seen:
            break
        assert time.monotonic() < deadline, (
            f"after 60 s a full MaxResults=1 walk still misses {len(own - seen)} of the 3 created lists"
        )
        time.sleep(2)

    sizes = [len(p["FirewallDomainLists"]) for p in pages]
    assert all(s <= 1 for s in sizes), f"MaxResults=1 pages held {sizes!r} items"
    assert pages[0].get("NextToken"), (
        f"the first MaxResults=1 page of at least 3 lists carried no NextToken: {pages[0]!r}"
    )
    assert len(pages) >= 3, f"3 own lists fit in {len(pages)} single-item pages"
    assert all(p.get("NextToken") for p in pages[:-1]), (
        "a page before the last returned no NextToken, so the walk could not have continued"
    )

    names = {
        item["Id"]: item.get("Name")
        for page in pages for item in page["FirewallDomainLists"] if item["Id"] in own
    }
    assert names == created, f"own lists were listed with names {names!r}, expected {created!r}"

    # A page size of 2 returns at most two per page and reaches the same own lists.
    pairs = _walk(rsv, 2, own, walk_deadline)
    pair_sizes = [len(p["FirewallDomainLists"]) for p in pairs]
    assert all(s <= 2 for s in pair_sizes), f"MaxResults=2 pages held {pair_sizes!r} items"
    missing = own - set(_ids(pairs))
    assert not missing, f"a MaxResults=2 walk missed {len(missing)} of the 3 created lists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
