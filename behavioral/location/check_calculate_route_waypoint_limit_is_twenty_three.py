"""calculate-route-waypoint-limit-is-twenty-three."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculate-route-waypoint-limit-is-twenty-three"
GROUP = "routing"
SERVICES = ["location"]

# A short east-west run through a dense street grid, so every stop sits close to a road.
_START = [-123.1290, 49.2790]
_END = [-123.0990, 49.2790]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stops(count: int) -> list[list[float]]:
    """``count`` evenly spaced intermediate stops strictly between the start and the end."""
    step = (_END[0] - _START[0]) / (count + 1)
    return [[round(_START[0] + step * (i + 1), 6), _START[1]] for i in range(count)]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the route to be refused, but it was calculated: {result!r}")


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A route through exactly 23 intermediate stops is calculated as 24 chained legs, and one
    more stop is refused as invalid, because 23 is the documented waypoint ceiling.

    Reference: https://docs.aws.amazon.com/location/previous/APIReference/API_CalculateRoute.html
    """
    geo = ctx.client("location")
    calculator = ctx.unique_name("sim2real-behav-routecalc-")
    geo.create_route_calculator(
        CalculatorName=calculator, DataSource="Esri", Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: geo.delete_route_calculator(CalculatorName=calculator),
            "ResourceNotFoundException",
        )
    )

    at_limit = geo.calculate_route(
        CalculatorName=calculator,
        DeparturePosition=_START,
        DestinationPosition=_END,
        WaypointPositions=_stops(23),
    )
    legs = at_limit["Legs"]
    assert len(legs) == 24, f"23 stops produced {len(legs)} legs, expected 24"
    for i in range(23):
        assert legs[i]["EndPosition"] == legs[i + 1]["StartPosition"], (
            f"leg {i} ends at {legs[i]['EndPosition']!r} but leg {i + 1} starts at "
            f"{legs[i + 1]['StartPosition']!r}; consecutive legs must share their stop"
        )
    summary_km = at_limit["Summary"]["Distance"]
    total = sum(leg["Distance"] for leg in legs)
    # Each leg and the summary may be rounded to 10 m on its own, so allow half of that per value.
    slack = 0.005 * (len(legs) + 1)
    assert abs(total - summary_km) <= slack, (
        f"legs sum to {total!r} km but the summary reports {summary_km!r} km"
    )

    got = _refusal(
        lambda: geo.calculate_route(
            CalculatorName=calculator,
            DeparturePosition=_START,
            DestinationPosition=_END,
            WaypointPositions=_stops(24),
        )
    )
    expected = ("ValidationException", "'WaypointPositions' must have length at most 23")
    assert got == expected, f"24 stops were refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
