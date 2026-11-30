"""describe-addon-versions-publishers-filter-matches-the-catalogue-publisher-field."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-addon-versions-publishers-filter-matches-the-catalogue-publisher-field"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_ADDON = "cert-manager"


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAddonVersions' publishers filter returns exactly the add-ons whose publisher field
    names it in the unfiltered catalog, and an unknown publisher returns an empty list.

    A caller finding cert-manager by its publisher relies on the filter being applied server-side.
    """
    eks = ctx.client("eks")
    catalog = {a["addonName"]: a for a in _walk(eks)}
    assert _ADDON in catalog, f"the unfiltered catalog does not list {_ADDON!r}"
    publisher = catalog[_ADDON].get("publisher")
    assert publisher, f"{_ADDON!r} carries no publisher: {catalog[_ADDON]!r}"
    want = sorted(n for n, a in catalog.items() if a.get("publisher") == publisher)
    assert len(want) < len(catalog), (
        f"every one of {len(catalog)} add-ons is published by {publisher!r}; the filter is untestable"
    )

    filtered = _walk(eks, publishers=[publisher])
    got = sorted(a["addonName"] for a in filtered)
    assert got == want, (
        f"publishers=[{publisher!r}] returned {got!r}; the catalog's {publisher!r} add-ons are {want!r}"
    )
    counts = {a["addonName"]: len(a.get("addonVersions") or []) for a in filtered}
    full_counts = {n: len(catalog[n].get("addonVersions") or []) for n in want}
    assert counts == full_counts, (
        f"the publisher filter changed the versions listed per add-on: {counts!r} vs {full_counts!r}"
    )

    unknown = eks.describe_addon_versions(publishers=["sim2real-no-such-publisher"])
    assert unknown["addons"] == [], (
        f"an unknown publisher returned {[a['addonName'] for a in unknown['addons']]!r}"
    )


def _walk(eks, **kwargs) -> list[dict]:
    """Every add-on entry for these filters, following nextToken."""
    out: list[dict] = []
    while True:
        resp = eks.describe_addon_versions(**kwargs)
        out.extend(resp["addons"])
        if not resp.get("nextToken"):
            return out
        kwargs["nextToken"] = resp["nextToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
