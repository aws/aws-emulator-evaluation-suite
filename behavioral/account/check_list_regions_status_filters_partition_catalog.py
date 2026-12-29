"""list-regions-status-filters-partition-catalog."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-regions-status-filters-partition-catalog"
GROUP = "filtering"
SERVICES = ["account"]

_STATUSES = ("ENABLED", "ENABLING", "DISABLING", "DISABLED", "ENABLED_BY_DEFAULT")


def _regions(account, **filters) -> list[dict]:
    pages = account.get_paginator("list_regions").paginate(**filters)
    return [r for page in pages for r in page["Regions"]]


def _names(regions: list[dict]) -> set[str]:
    return {r["RegionName"] for r in regions}


def _snapshot(account) -> tuple[list[dict], list[dict], list[dict], dict[str, list[dict]]]:
    """The unfiltered, empty-filter, all-status and each single-status listing, read together."""
    return (
        _regions(account),
        _regions(account, RegionOptStatusContains=[]),
        _regions(account, RegionOptStatusContains=list(_STATUSES)),
        {status: _regions(account, RegionOptStatusContains=[status]) for status in _STATUSES},
    )


def _consistent(snap) -> bool:
    """Whether every listing in one snapshot names the same Regions under the same statuses."""
    everything, empty_filter, all_filter, parts = snap
    status_of = {r["RegionName"]: r["RegionOptStatus"] for r in everything}
    singles = [(r["RegionName"], r["RegionOptStatus"], s) for s, listed in parts.items() for r in listed]
    return (
        {(r["RegionName"], r["RegionOptStatus"]) for r in empty_filter} == set(status_of.items())
        and {(r["RegionName"], r["RegionOptStatus"]) for r in all_filter} == set(status_of.items())
        and len(singles) == len(status_of)
        and all(status_of.get(name) == got == asked for name, got, asked in singles)
    )


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The five single-status ListRegions filters split the Region catalog into disjoint sets whose
    union is the unfiltered listing; an empty filter and the all-status filter return it whole.
    """
    account = ctx.client("account")

    # A Region changing status between reads can drop out of one listing or show in two, so the
    # whole set of listings is re-read, a bounded number of times, until one snapshot agrees.
    for _attempt in range(3):
        snap = _snapshot(account)
        if _consistent(snap):
            break
        time.sleep(2)

    everything, empty_filter, all_filter, parts = snap
    catalog = _names(everything)
    assert len(catalog) == len(everything), f"ListRegions listed a Region twice: {everything!r}"
    assert ctx.region in catalog, f"{ctx.region!r} is missing from the Region catalog {sorted(catalog)!r}"
    unknown = sorted({r["RegionOptStatus"] for r in everything} - set(_STATUSES))
    assert not unknown, f"ListRegions reported statuses outside {_STATUSES!r}: {unknown!r}"
    assert _names(empty_filter) == catalog, (
        f"an empty status filter listed {sorted(_names(empty_filter) ^ catalog)!r} differently from no filter"
    )
    assert _names(all_filter) == catalog, (
        f"the all-status filter listed {sorted(_names(all_filter) ^ catalog)!r} differently from no filter"
    )
    for status, listed in parts.items():
        stray = sorted(r["RegionName"] for r in listed if r["RegionOptStatus"] != status)
        assert not stray, f"the {status!r} filter returned Regions in another status: {stray!r}"
    names = {status: _names(listed) for status, listed in parts.items()}
    union = set().union(*names.values())
    assert sum(len(n) for n in names.values()) == len(union), (
        f"a Region appeared under two status filters: {names!r}"
    )
    assert union == catalog, (
        f"the status filters together missed or added {sorted(union ^ catalog)!r} against the catalog"
    )
    assert ctx.region in names["ENABLED"] | names["ENABLED_BY_DEFAULT"], (
        f"{ctx.region!r} is not listed under an enabled status: {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
