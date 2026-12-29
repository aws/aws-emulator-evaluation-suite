"""list-target-domains-pages-match-unpaged-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-target-domains-pages-match-unpaged-listing"
GROUP = "pagination"
SERVICES = ["securityagent"]

_LABELS = ("alpha", "bravo", "charlie")
_DOMAIN_ID = re.compile(r"td-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ctx, sa, page_size: int | None) -> tuple[list, list]:
    """Every page of ListTargetDomains, following nextToken to its end; returns (pages, summaries)."""
    pages, items, token = [], [], None
    while True:
        kwargs = {}
        if page_size is not None:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        page = sa.list_target_domains(**kwargs)
        batch = page.get("targetDomainSummaries", [])
        pages.append(batch)
        items.extend(batch)
        token = page.get("nextToken")
        if not token:
            return pages, items
        left = ctx.time_left()
        assert left is None or left > 30, f"ListTargetDomains still paging after {len(pages)} pages"


def _own(items: list, ids: set) -> list:
    return [(s["targetDomainId"], s["domainName"], s.get("verificationStatus")) for s in items
            if s["targetDomainId"] in ids]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTargetDomains walked one item per page lists each of the caller's target domains exactly
    once, with the same name and status as the unpaged walk, and no page exceeds its maxResults."""
    sa = ctx.client("securityagent")
    stem = ctx.unique_name("sim2real-behav-tdpage-").lower()

    made = {}
    for label in _LABELS:
        name = f"{label}.{stem}.example.com"
        out = sa.create_target_domain(
            targetDomainName=name, verificationMethod="DNS_TXT", tags={"sim2real": CHECK}
        )
        domain_id = out["targetDomainId"]
        ctx.on_cleanup(
            _teardown(lambda d=domain_id: sa.delete_target_domain(targetDomainId=d),
                      "ResourceNotFoundException")
        )
        assert isinstance(domain_id, str) and _DOMAIN_ID.fullmatch(domain_id), (
            f"CreateTargetDomain returned the id {domain_id!r}, not td- and a UUID"
        )
        made[domain_id] = name
    assert len(made) == len(_LABELS), f"three creates returned {len(made)} distinct ids: {made!r}"
    ids = set(made)

    deadline = time.monotonic() + (60.0 if ctx.time_left() is None else max(5.0, min(60.0, ctx.time_left() - 90)))
    while True:
        _, unpaged = _walk(ctx, sa, None)
        whole = _own(unpaged, ids)
        if {d for d, _, _ in whole} == ids or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(d for d, _, _ in whole) == sorted(ids), (
        f"the unpaged listing held {len(whole)} of the {len(ids)} new domains: {whole!r}"
    )
    assert {d: n for d, n, _ in whole} == made, f"the unpaged listing named the domains {whole!r}"
    assert {s for _, _, s in whole} == {"PENDING"}, f"unverified domains listed as {whole!r}"

    pages, paged = _walk(ctx, sa, 1)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert oversized == [], f"maxResults=1 returned pages of sizes {oversized!r}"
    mine = _own(paged, ids)
    seen = [d for d, _, _ in mine]
    repeated = sorted({d for d in seen if seen.count(d) > 1})
    assert repeated == [], f"the one-per-page walk listed {len(repeated)} domain(s) twice: {mine!r}"
    assert sorted(mine) == sorted(whole), (
        f"the one-per-page walk listed {sorted(mine)!r}, the unpaged walk {sorted(whole)!r}"
    )
    all_ids = [s["targetDomainId"] for s in paged]
    assert len(all_ids) == len(set(all_ids)), f"the paged walk repeated an item across {len(pages)} pages"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
