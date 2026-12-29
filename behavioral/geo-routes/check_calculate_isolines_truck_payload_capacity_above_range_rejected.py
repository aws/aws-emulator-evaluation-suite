"""calculate-isolines-truck-payload-capacity-above-range-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculate-isolines-truck-payload-capacity-above-range-rejected"
GROUP = "request-limits"
SERVICES = ["geo-routes"]

_ORIGIN = [-122.3321, 47.6062]
_MAX_PAYLOAD = 4294967295


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _isolines(client, payload):
    return client.calculate_isolines(
        Origin=_ORIGIN,
        TravelMode="Truck",
        Thresholds={"Distance": [2000]},
        TravelModeOptions={"Truck": {"PayloadCapacity": payload}},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TravelModeOptions.Truck.PayloadCapacity accepts up to 4294967295 kg and yields the truck
    isoline; one kilogram more is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_IsolineTruckOptions.html
    """
    client = ctx.client("geo-routes")

    resp = _isolines(client, _MAX_PAYLOAD)
    isolines = resp["Isolines"]
    assert len(isolines) == 1, f"one distance threshold gave {len(isolines)} isolines: {isolines!r}"
    assert isolines[0]["DistanceThreshold"] == 2000, f"isoline threshold was {isolines[0]!r}"

    got = _refusal(lambda: _isolines(client, _MAX_PAYLOAD + 1))
    assert got == (
        "ValidationException",
        f"'TravelModeOptions.Truck.PayloadCapacity' must not be greater than {_MAX_PAYLOAD}",
    ), f"PayloadCapacity {_MAX_PAYLOAD + 1} gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
