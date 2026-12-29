"""search-nearby-business-chain-include-exclude."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "search-nearby-business-chain-include-exclude"
GROUP = "filters"
SERVICES = ["geo-places"]

_CENTRE = [-122.6765, 45.5231]  # downtown Portland, Oregon
_RADIUS_M = 4000
_CHAIN = "Chevron"
_NEAR_M = 150


def _chain_ids(item: dict) -> set:
    return {c.get("Id") for c in item.get("BusinessChains", [])}


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A business-chain inclusion filter returns only places of that chain inside the radius, and
    the matching exclusion filter drops a chain place that an unfiltered
    search around it returns.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/places-filtering.html
    """
    geo = ctx.client("geo-places")

    included = geo.search_nearby(
        QueryPosition=_CENTRE, QueryRadius=_RADIUS_M, MaxResults=20,
        Filter={"IncludeBusinessChains": [_CHAIN]},
    )["ResultItems"]
    assert included, f"no {_CHAIN} place was found within {_RADIUS_M} m of the query position"
    for item in included:
        assert _CHAIN in _chain_ids(item), (
            f"inclusion filter returned {item.get('Title')!r} with chains {sorted(_chain_ids(item))!r}"
        )
        assert item["Distance"] <= _RADIUS_M, (
            f"{item.get('Title')!r} lies {item['Distance']!r} m away, outside the {_RADIUS_M} m radius"
        )

    # Around one included place, an unfiltered search must return it, so the exclusion filter
    # has a chain place to drop from that same neighbourhood.
    anchor = included[0]
    baseline = geo.search_nearby(
        QueryPosition=anchor["Position"], QueryRadius=_NEAR_M, MaxResults=100,
    )["ResultItems"]
    assert anchor["PlaceId"] in {i["PlaceId"] for i in baseline}, (
        f"an unfiltered search within {_NEAR_M} m of {anchor.get('Title')!r} did not return it"
    )

    excluded = geo.search_nearby(
        QueryPosition=anchor["Position"], QueryRadius=_NEAR_M, MaxResults=100,
        Filter={"ExcludeBusinessChains": [_CHAIN]},
    )["ResultItems"]
    leaked = [i.get("Title") for i in excluded if _CHAIN in _chain_ids(i)]
    assert not leaked, f"exclusion filter still returned {_CHAIN} places: {leaked!r}"
    assert anchor["PlaceId"] not in {i["PlaceId"] for i in excluded}, (
        f"exclusion filter still returned {anchor.get('Title')!r}, a {_CHAIN} place"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
