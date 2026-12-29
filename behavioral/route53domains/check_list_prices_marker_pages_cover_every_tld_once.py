"""list-prices-marker-pages-cover-every-tld-once."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-prices-marker-pages-cover-every-tld-once"
GROUP = "pagination"
SERVICES = ["route53domains"]

_SMALL_PAGE = 100
_LARGE_PAGE = 1000
_MAX_PAGES = 30


def _walk(r53d, page_size: int) -> list[list[dict]]:
    """Every ListPrices page at ``page_size``, the first request sent without a Marker."""
    pages = []
    kwargs = {"MaxItems": page_size}
    for _ in range(_MAX_PAGES):
        resp = r53d.list_prices(**kwargs)
        pages.append(resp["Prices"])
        marker = resp.get("NextPageMarker")
        if not marker:
            return pages
        assert isinstance(marker, str), (
            f"NextPageMarker is a {type(marker).__name__}, expected a non-empty string"
        )
        kwargs = {"MaxItems": page_size, "Marker": marker}
    raise AssertionError(f"ListPrices still returned a NextPageMarker after {_MAX_PAGES} pages")


def _names_once(pages: list[list[dict]], page_size: int) -> list[str]:
    """The TLD names of a walk, after asserting each page fits MaxItems, no page before the
    last is empty and no TLD appears twice."""
    oversized = [len(p) for p in pages if len(p) > page_size]
    assert not oversized, f"pages of {oversized!r} entries exceed MaxItems={page_size}"
    assert all(pages[:-1]), (
        f"at MaxItems={page_size} an empty page came before the last: "
        f"sizes {[len(p) for p in pages]!r}"
    )
    names = [e["Name"] for page in pages for e in page]
    dupes = sorted({n for n in names if names.count(n) > 1})
    assert not dupes, f"at MaxItems={page_size} TLDs listed more than once: {dupes!r}"
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following NextPageMarker through ListPrices yields every TLD exactly once, with pages
    no larger than MaxItems, and the same TLDs and prices whatever the page size.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_domains_ListPrices.html
    """
    # Route 53 Domains is served only from us-east-1.
    r53d = ctx.client("route53domains", region="us-east-1")

    small = _walk(r53d, _SMALL_PAGE)
    names = _names_once(small, _SMALL_PAGE)
    assert len(small) > 1, (
        f"{len(names)} TLDs fit on one page of {_SMALL_PAGE}; the walk exercised no Marker"
    )

    large = _walk(r53d, _LARGE_PAGE)
    _names_once(large, _LARGE_PAGE)
    by_small = {e["Name"]: e for page in small for e in page}
    by_large = {e["Name"]: e for page in large for e in page}
    assert set(by_small) == set(by_large), (
        f"page size changed the TLD set: only at {_SMALL_PAGE}: "
        f"{sorted(set(by_small) - set(by_large))!r}, only at {_LARGE_PAGE}: "
        f"{sorted(set(by_large) - set(by_small))!r}"
    )
    changed = sorted(n for n in by_small if by_small[n] != by_large[n])
    assert not changed, f"prices differ between page sizes for {changed!r}"
    assert {"com", "net", "org"} <= set(by_small), (
        f"the walked list lacks a common TLD: {sorted({'com', 'net', 'org'} - set(by_small))!r}"
    )

    # A TLD first seen on a later page reads the same through a direct Tld lookup.
    later = small[-1][0]["Name"]
    direct = r53d.list_prices(Tld=later)["Prices"]
    assert direct == [by_small[later]], (
        f"ListPrices(Tld={later!r}) returned {direct!r}, the paged entry was {by_small[later]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
