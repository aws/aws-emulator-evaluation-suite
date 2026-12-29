"""calculate-isolines-avoid-polygon-second-ring-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculate-isolines-avoid-polygon-second-ring-rejected"
GROUP = "request-limits"
SERVICES = ["geo-routes"]

_ORIGIN = [-122.3321, 47.6062]
# A closed ring east of the origin, and a second closed ring inside it.
_OUTER = [[-122.32, 47.60], [-122.31, 47.60], [-122.31, 47.61], [-122.32, 47.61], [-122.32, 47.60]]
_INNER = [
    [-122.318, 47.602], [-122.312, 47.602], [-122.312, 47.608], [-122.318, 47.608],
    [-122.318, 47.602],
]


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _isolines(client, rings):
    return client.calculate_isolines(
        Origin=_ORIGIN,
        TravelMode="Car",
        Thresholds={"Time": [300]},
        Avoid={"Areas": [{"Geometry": {"Polygon": rings}}]},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An avoidance area's Polygon holds exactly one ring: one ring still yields the isoline,
    and a second ring is refused with ValidationException rather than ignored.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_IsolineAvoidanceAreaGeometry.html
    """
    client = ctx.client("geo-routes")

    resp = _isolines(client, [_OUTER])
    isolines = resp["Isolines"]
    assert len(isolines) == 1, f"one time threshold gave {len(isolines)} isolines: {isolines!r}"
    assert isolines[0]["TimeThreshold"] == 300, f"isoline threshold was {isolines[0]!r}"
    assert isolines[0]["Geometries"], f"the isoline has no geometry: {isolines[0]!r}"

    got = _refusal(lambda: _isolines(client, [_OUTER, _INNER]))
    assert got == ("ValidationException", "'Avoid.Areas[0].Geometry.Polygon' must have length at most 1"), (
        f"a two-ring avoidance polygon gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
