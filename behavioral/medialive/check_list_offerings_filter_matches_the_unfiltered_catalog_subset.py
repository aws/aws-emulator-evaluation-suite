"""list-offerings-filter-matches-the-unfiltered-catalog-subset."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-offerings-filter-matches-the-unfiltered-catalog-subset"
GROUP = "offerings"
SERVICES = ["medialive"]

_FILTER = {"ResourceType": "INPUT", "Codec": "AVC", "Resolution": "HD"}
_SPEC_KEYS = {"ResourceType": "ResourceType", "Codec": "Codec", "Resolution": "Resolution"}


def _offerings(ml, page_size, **filters):
    """Every offering across all pages of ListOfferings, following NextToken by hand, and the
    number of offerings each page held."""
    out, token, sizes = [], None, []
    while True:
        kw = dict(filters, MaxResults=page_size)
        if token:
            kw["NextToken"] = token
        page = ml.list_offerings(**kw)
        sizes.append(len(page.get("Offerings", [])))
        out.extend(page.get("Offerings", []))
        token = page.get("NextToken")
        if not token:
            return out, sizes
        assert len(sizes) < 200, f"ListOfferings still paging after {len(sizes)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A filtered ListOfferings at MaxResults=5 holds at most five offerings a page and, followed
    by NextToken, returns exactly the offerings of the unfiltered listing whose resource
    specification matches every filter, each once.
    """
    ml = ctx.client("medialive")

    everything, _ = _offerings(ml, 1000)
    assert everything, "the unfiltered ListOfferings returned no offerings"
    expected = {
        o["OfferingId"] for o in everything
        if all(o["ResourceSpecification"].get(_SPEC_KEYS[k]) == v for k, v in _FILTER.items())
    }
    assert expected, f"no unfiltered offering matches {_FILTER!r}"

    filtered, sizes = _offerings(ml, 5, **_FILTER)
    oversized = [n for n in sizes if n > 5]
    assert oversized == [], f"pages at MaxResults=5 held {oversized!r} offerings"
    ids = [o["OfferingId"] for o in filtered]
    assert len(ids) == len(set(ids)), f"a paged filtered listing repeated offerings: {sorted(ids)!r}"
    assert set(ids) == expected, (
        f"filtered listing {sorted(ids)!r} differs from the matching unfiltered subset "
        f"{sorted(expected)!r}"
    )

    mismatched = [
        (o["OfferingId"], o["ResourceSpecification"]) for o in filtered
        if any(o["ResourceSpecification"].get(_SPEC_KEYS[k]) != v for k, v in _FILTER.items())
    ]
    assert mismatched == [], f"filtered offerings outside {_FILTER!r}: {mismatched!r}"
    wrong_region = sorted({o.get("Region") for o in filtered} - {ctx.region})
    assert wrong_region == [], f"offerings listed in {ctx.region!r} name regions {wrong_region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
