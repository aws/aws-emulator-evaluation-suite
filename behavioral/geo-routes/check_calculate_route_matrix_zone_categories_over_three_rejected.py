"""calculate-route-matrix-zone-categories-over-three-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculate-route-matrix-zone-categories-over-three-rejected"
GROUP = "request-limits"
SERVICES = ["geo-routes"]

_PIKE_PLACE = [-122.3422, 47.6097]
_UW_CAMPUS = [-122.3035, 47.6553]
_ALL_CATEGORIES = ["CongestionPricing", "Environmental", "Vignette"]


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _matrix(client, categories):
    return client.calculate_route_matrix(
        Origins=[{"Position": _PIKE_PLACE}],
        Destinations=[{"Position": _UW_CAMPUS}],
        RoutingBoundary={"Unbounded": True},
        Avoid={"ZoneCategories": [{"Category": c} for c in categories]},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Avoid.ZoneCategories holds at most 3 entries: all three categories still yield a routed
    1x1 matrix, and a fourth entry is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_RouteMatrixAvoidanceOptions.html
    """
    client = ctx.client("geo-routes")

    resp = _matrix(client, _ALL_CATEGORIES)
    rows = resp["RouteMatrix"]
    assert len(rows) == 1 and len(rows[0]) == 1, f"expected a 1x1 matrix, got {rows!r}"
    entry = rows[0][0]
    assert "Error" not in entry, f"the pair inside the city was not routed: {entry!r}"
    assert entry["Distance"] > 0 and entry["Duration"] > 0, f"empty route entry: {entry!r}"
    assert resp["ErrorCount"] == 0, f"ErrorCount was {resp['ErrorCount']!r} for a routed pair"

    got = _refusal(lambda: _matrix(client, _ALL_CATEGORIES + ["Vignette"]))
    assert got == ("ValidationException", "'Avoid.ZoneCategories' must have length at most 3"), (
        f"four zone categories gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
