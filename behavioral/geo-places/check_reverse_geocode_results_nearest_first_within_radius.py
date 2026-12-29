"""reverse-geocode-results-nearest-first-within-radius."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "reverse-geocode-results-nearest-first-within-radius"
GROUP = "ranking"
SERVICES = ["geo-places"]

# A downtown Denver block, dense enough to hold several addresses within the radius.
_POSITION = [-104.98741, 39.74398]
_RADIUS_M = 400
_LIMIT = 8


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReverseGeocode returns at most MaxResults places, none farther than QueryRadius,
    ranked nearest first by their reported Distance.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/reverse-geocode.html
    """
    places = ctx.client("geo-places")
    resp = places.reverse_geocode(
        QueryPosition=_POSITION, QueryRadius=_RADIUS_M, MaxResults=_LIMIT
    )
    items = resp.get("ResultItems")
    assert isinstance(items, list), f"ResultItems was {items!r}, expected a list"
    assert 2 <= len(items) <= _LIMIT, (
        f"got {len(items)} results for MaxResults={_LIMIT} in a dense block, expected 2..{_LIMIT}"
    )

    distances = [item.get("Distance") for item in items]
    assert all(isinstance(d, int) and d >= 0 for d in distances), (
        f"every result should carry a non-negative integer Distance, got {distances!r}"
    )
    assert max(distances) <= _RADIUS_M, (
        f"a result lies {max(distances)} m away, beyond QueryRadius {_RADIUS_M} m: {distances!r}"
    )
    assert distances == sorted(distances), (
        f"results are not ranked nearest first: distances {distances!r}"
    )

    ids = [item.get("PlaceId") for item in items]
    assert all(isinstance(i, str) and i for i in ids), f"a result lacks a PlaceId: {ids!r}"
    assert len(set(ids)) == len(ids), f"a place appears twice in one answer: {len(ids)} ids, {len(set(ids))} distinct"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
