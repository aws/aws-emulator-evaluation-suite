"""record-type-eq-and-ne-filters-partition-the-index."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = 'record-type-eq-and-ne-filters-partition-the-index'
GROUP = 'filters'
SERVICES = ['agent-discovery']

# AWS serves this API from us-east-1 among the commercial Regions this runs in.
_REGION = "us-east-1"
_MAX_PAGES = 20


def _search_all(ad, filters=None) -> list[dict]:
    """Every record a search returns, read page by page until no nextToken remains."""
    request = {"maxResults": 100}
    if filters is not None:
        request["filters"] = filters
    records: list[dict] = []
    for _ in range(_MAX_PAGES):
        page = ad.search_public_records(**request)
        records.extend(page["records"])
        token = page.get("nextToken")
        if not token:
            return records
        request["nextToken"] = token
    raise AssertionError(f"a search with filters {filters!r} still had a nextToken after {_MAX_PAGES} pages")


def _keys(records: list[dict]) -> set[str]:
    return {json.dumps(r["identifier"], sort_keys=True) for r in records}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A recordType $eq filter returns only records of that type and the matching $ne filter only
    the others; the two are disjoint and together cover every record the unfiltered search holds.
    """
    ad = ctx.client("agent-discovery", region=_REGION)

    before = _search_all(ad)
    types = sorted({r["recordType"] for r in before})
    assert len(types) >= 2, f"the unfiltered search holds records of {len(types)} type(s), expected at least 2"
    chosen = types[0]

    same = _search_all(ad, {"recordType": {"$eq": chosen}})
    assert same, f"recordType $eq {chosen!r} returned nothing, though the unfiltered search holds such records"
    stray = sorted({r["recordType"] for r in same} - {chosen})
    assert not stray, f"recordType $eq {chosen!r} also returned records of type {stray!r}"

    other = _search_all(ad, {"recordType": {"$ne": chosen}})
    assert other, f"recordType $ne {chosen!r} returned nothing, though the unfiltered search holds other types"
    leaked = sum(1 for r in other if r["recordType"] == chosen)
    assert not leaked, f"recordType $ne {chosen!r} returned {leaked} record(s) of that type"

    after = _search_all(ad)
    same_keys, other_keys = _keys(same), _keys(other)
    assert not same_keys & other_keys, (
        f"{len(same_keys & other_keys)} record(s) matched both $eq and $ne {chosen!r}"
    )

    # The index is live: a record present in both unfiltered reads must be in one partition, and
    # no partition may hold a record that neither unfiltered read returned.
    stable, seen = _keys(before) & _keys(after), _keys(before) | _keys(after)
    union = same_keys | other_keys
    assert stable <= union, (
        f"{len(stable - union)} record(s) in both unfiltered searches matched neither $eq nor $ne {chosen!r}"
    )
    assert union <= seen, (
        f"$eq and $ne {chosen!r} returned {len(union - seen)} record(s) that no unfiltered search returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
