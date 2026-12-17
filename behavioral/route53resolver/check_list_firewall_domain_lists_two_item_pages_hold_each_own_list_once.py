"""list-firewall-domain-lists-two-item-pages-hold-each-own-list-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-domain-lists-two-item-pages-hold-each-own-list-once"
GROUP = "pagination"
SERVICES = ["route53resolver"]

_PAGE = 2
_OWN = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(r53r, page_size: int) -> list[list[dict]]:
    """Every page ListFirewallDomainLists serves at ``page_size``, following NextToken to the end."""
    pages: list[list[dict]] = []
    kwargs: dict = {"MaxResults": page_size}
    while True:
        answer = r53r.list_firewall_domain_lists(**kwargs)
        pages.append(answer["FirewallDomainLists"])
        if answer.get("NextToken") is None:
            return pages
        token = answer["NextToken"]
        assert isinstance(token, str) and token, (
            f"page {len(pages)} of ListFirewallDomainLists issued a NextToken of {type(token).__name__} "
            f"length {len(token) if isinstance(token, str) else 'n/a'}, expected a non-empty string"
        )
        if len(pages) > 200:
            raise AssertionError(f"ListFirewallDomainLists still issued a NextToken after {len(pages)} pages")
        kwargs = {"MaxResults": page_size, "NextToken": token}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListFirewallDomainLists two items at a time serves each list once, never more than
    two per page, and each of the caller's lists exactly as the full-page walk describes it.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListFirewallDomainLists.html
    """
    r53r = ctx.client("route53resolver")

    own: dict[str, str] = {}
    for i in range(_OWN):
        name = ctx.unique_name(f"sim2real-fdl-page{i}-")
        created = r53r.create_firewall_domain_list(
            Name=name,
            CreatorRequestId=ctx.unique_name("sim2real-req-"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["FirewallDomainList"]
        list_id = created["Id"]
        shaped = isinstance(list_id, str) and len(list_id) <= 64 and re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id)
        assert shaped, (
            f"CreateFirewallDomainList returned an Id of length {len(str(list_id))} not shaped rslvr-fdl-<hex>"
        )
        assert created["Name"] == name, f"CreateFirewallDomainList echoed Name {created['Name']!r}, sent {name!r}"
        ctx.on_cleanup(
            _teardown(
                lambda lid=list_id: r53r.delete_firewall_domain_list(FirewallDomainListId=lid),
                "ResourceNotFoundException",
            )
        )
        own[list_id] = name

    # A new list can take a moment to reach the listing; wait until every one of them is there.
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60))
    deadline = time.monotonic() + budget
    while True:
        full = [item for page in _walk(r53r, 100) for item in page]
        listed = {item["Id"] for item in full}
        if set(own) <= listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(set(own) - listed)} of the {_OWN} new domain lists were still unlisted after {budget}s"
            )
        time.sleep(2)

    pages = _walk(r53r, _PAGE)
    oversized = [len(p) for p in pages if len(p) > _PAGE]
    assert not oversized, f"MaxResults={_PAGE} served pages of sizes {oversized!r}"
    assert len(pages) >= 2, (
        f"{_OWN} own lists at MaxResults={_PAGE} came back in {len(pages)} page(s), expected at least 2"
    )
    paged = [item for page in pages for item in page]
    paged_ids = [item["Id"] for item in paged]
    repeated = sorted({i for i in paged_ids if paged_ids.count(i) > 1})
    assert not repeated, f"the {_PAGE}-item walk served {len(repeated)} list id(s) more than once"

    own_counts = {name: paged_ids.count(list_id) for list_id, name in own.items()}
    assert all(n == 1 for n in own_counts.values()), (
        f"each own list should appear once in the {_PAGE}-item walk; counts by name {own_counts!r}"
    )

    by_id_full = {item["Id"]: item for item in full if item["Id"] in own}
    by_id_paged = {item["Id"]: item for item in paged if item["Id"] in own}
    differing = {
        own[i]: (by_id_paged[i], by_id_full[i]) for i in own if by_id_paged[i] != by_id_full[i]
    }
    assert not differing, f"own lists differ between the paged and full walks as (paged, full): {differing!r}"
    names = {by_id_paged[i]["Name"] for i in own}
    assert names == set(own.values()), (
        f"the paged walk names the own lists {sorted(names)!r}, sent {sorted(own.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
