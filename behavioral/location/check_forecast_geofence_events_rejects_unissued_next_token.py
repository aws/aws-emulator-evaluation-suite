"""forecast-geofence-events-rejects-unissued-next-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forecast-geofence-events-rejects-unissued-next-token"
GROUP = "geofencing"
SERVICES = ["location"]

_NOT_FOUND = "ResourceNotFoundException"
_FORGED = "c2ltMnJlYWwtZm9yZWNhc3QtcGFnZQ"
_EXPECTED_MESSAGE = "'NextToken' must be a valid token."
_DEVICE = [-122.335, 47.608]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A containment check over two geofences holding the device pages one IDLE event at a time
    through the NextToken ForecastGeofenceEvents issued, and refuses a token it never issued.
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-loc-fctok-")
    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda c=collection: loc.delete_geofence_collection(CollectionName=c), _NOT_FOUND))

    for gid, radius in (("campus-inner", 800.0), ("campus-outer", 2500.0)):
        loc.put_geofence(CollectionName=collection, GeofenceId=gid,
                         Geometry={"Circle": {"Center": _DEVICE, "Radius": radius}})

    def forecast(**extra):
        return loc.forecast_geofence_events(
            CollectionName=collection, DeviceState={"Position": _DEVICE}, MaxResults=1, **extra)

    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    while True:
        first = forecast()
        if first.get("NextToken"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60s the first single-event page still carried no NextToken: {first!r}"
            )
        time.sleep(2)
    issued = first["NextToken"]

    got = _refusal(lambda: forecast(NextToken=_FORGED))
    assert got == ("ValidationException", _EXPECTED_MESSAGE), (
        f"an unissued NextToken drew {got!r}, expected ValidationException with "
        f"{_EXPECTED_MESSAGE!r}"
    )

    second = forecast(NextToken=issued)
    events = first["ForecastedEvents"] + second["ForecastedEvents"]
    seen = sorted((e["GeofenceId"], e["EventType"]) for e in events)
    assert seen == [("campus-inner", "IDLE"), ("campus-outer", "IDLE")], (
        f"the issued token's two pages forecast {seen!r}, expected one IDLE per geofence"
    )
    assert not second.get("NextToken"), (
        f"the last page of two events carried a further NextToken: {second.get('NextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
