"""calculate-route-matrix-car-max-speed-above-range-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculate-route-matrix-car-max-speed-above-range-rejected"
GROUP = "request-limits"
SERVICES = ["geo-routes"]

_PIKE_PLACE = [-122.3422, 47.6097]
_UW_CAMPUS = [-122.3035, 47.6553]
_TOP_SPEED = 252.0
_LOW_SPEED = 3.6


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _matrix(client, max_speed):
    return client.calculate_route_matrix(
        Origins=[{"Position": _PIKE_PLACE}],
        Destinations=[{"Position": _UW_CAMPUS}],
        RoutingBoundary={"Unbounded": True},
        TravelMode="Car",
        TravelModeOptions={"Car": {"MaxSpeed": max_speed}},
    )


def _entry(resp, label):
    rows = resp["RouteMatrix"]
    assert len(rows) == 1 and len(rows[0]) == 1, f"{label}: expected a 1x1 matrix, got {rows!r}"
    entry = rows[0][0]
    assert "Error" not in entry and entry["Duration"] > 0, f"{label}: pair not routed: {entry!r}"
    return entry


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TravelModeOptions.Car.MaxSpeed spans 3.6 to 252.0 km/h: both ends are routed, the
    lowest cap takes longer than the highest, and 252.1 is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_RouteMatrixCarOptions.html
    """
    client = ctx.client("geo-routes")

    fast = _entry(_matrix(client, _TOP_SPEED), f"MaxSpeed {_TOP_SPEED}")
    slow = _entry(_matrix(client, _LOW_SPEED), f"MaxSpeed {_LOW_SPEED}")
    assert slow["Duration"] > fast["Duration"], (
        f"capping the car at {_LOW_SPEED} km/h gave duration {slow['Duration']!r}, "
        f"not longer than {fast['Duration']!r} at {_TOP_SPEED} km/h"
    )

    got = _refusal(lambda: _matrix(client, 252.1))
    assert got == (
        "ValidationException", "'TravelModeOptions.Car.MaxSpeed' must not be greater than 252"
    ), f"MaxSpeed 252.1 gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
