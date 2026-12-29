"""search-nearby-food-type-include-exclude."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "search-nearby-food-type-include-exclude"
GROUP = "filters"
SERVICES = ["geo-places"]

_CENTRE = [-122.6765, 45.5231]  # downtown Portland, Oregon
_RADIUS_M = 2500
_FOOD = "pizza"
_NEAR_M = 150


def _food_ids(item: dict) -> set:
    return {f.get("Id") for f in item.get("FoodTypes", [])}


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A food-type inclusion filter returns only places serving that food type, and the matching
    exclusion filter drops a place serving it that an unfiltered
    search around it returns.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/places-filtering.html
    """
    geo = ctx.client("geo-places")

    included = geo.search_nearby(
        QueryPosition=_CENTRE, QueryRadius=_RADIUS_M, MaxResults=20,
        Filter={"IncludeFoodTypes": [_FOOD]},
    )["ResultItems"]
    assert included, f"no place serving {_FOOD!r} was found within {_RADIUS_M} m"
    for item in included:
        assert _FOOD in _food_ids(item), (
            f"inclusion filter returned {item.get('Title')!r} with food types {sorted(_food_ids(item))!r}"
        )

    # Around one included place, an unfiltered search must return it, so the exclusion filter
    # has a place serving the food type to drop from that same neighbourhood.
    anchor = included[0]
    baseline = geo.search_nearby(
        QueryPosition=anchor["Position"], QueryRadius=_NEAR_M, MaxResults=100,
    )["ResultItems"]
    assert anchor["PlaceId"] in {i["PlaceId"] for i in baseline}, (
        f"an unfiltered search within {_NEAR_M} m of {anchor.get('Title')!r} did not return it"
    )

    excluded = geo.search_nearby(
        QueryPosition=anchor["Position"], QueryRadius=_NEAR_M, MaxResults=100,
        Filter={"ExcludeFoodTypes": [_FOOD]},
    )["ResultItems"]
    leaked = [i.get("Title") for i in excluded if _FOOD in _food_ids(i)]
    assert not leaked, f"exclusion filter still returned places serving {_FOOD!r}: {leaked!r}"
    assert anchor["PlaceId"] not in {i["PlaceId"] for i in excluded}, (
        f"exclusion filter still returned {anchor.get('Title')!r}, which serves {_FOOD!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
