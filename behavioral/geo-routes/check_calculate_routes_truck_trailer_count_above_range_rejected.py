"""calculate-routes-truck-trailer-count-above-range-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculate-routes-truck-trailer-count-above-range-rejected"
GROUP = "request-limits"
SERVICES = ["geo-routes"]

_PIKE_PLACE = [-122.3422, 47.6097]
_UW_CAMPUS = [-122.3035, 47.6553]
_MAX_TRAILERS = 255


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _routes(client, trailers):
    return client.calculate_routes(
        Origin=_PIKE_PLACE,
        Destination=_UW_CAMPUS,
        TravelMode="Truck",
        TravelModeOptions={"Truck": {"Trailer": {"TrailerCount": trailers}}},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TravelModeOptions.Truck.Trailer.TrailerCount accepts up to 255 and still answers a truck
    route; 256 trailers is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_RouteTrailerOptions.html
    """
    client = ctx.client("geo-routes")

    resp = _routes(client, _MAX_TRAILERS)
    routes = resp["Routes"]
    assert routes, f"no route for a truck with {_MAX_TRAILERS} trailers: {resp!r}"
    modes = {leg["TravelMode"] for leg in routes[0]["Legs"]}
    assert "Truck" in modes, f"the route has no truck leg; leg modes were {sorted(modes)!r}"

    got = _refusal(lambda: _routes(client, _MAX_TRAILERS + 1))
    assert got == (
        "ValidationException",
        f"'TravelModeOptions.Truck.Trailer.TrailerCount' must not be greater than {_MAX_TRAILERS}",
    ), f"TrailerCount {_MAX_TRAILERS + 1} gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
