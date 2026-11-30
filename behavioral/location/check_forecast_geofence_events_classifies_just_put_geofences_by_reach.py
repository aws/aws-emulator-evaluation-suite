"""forecast-geofence-events-classifies-just-put-geofences-by-reach."""
from __future__ import annotations

import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forecast-geofence-events-classifies-just-put-geofences-by-reach"
GROUP = "geofencing"
SERVICES = ["location"]

_NOT_FOUND = "ResourceNotFoundException"
_DEVICE = [-122.335, 47.608]
_KM_PER_DEG_LAT = 111.2


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _north(km: float) -> list:
    """The point ``km`` kilometres due north of the device."""
    return [_DEVICE[0], _DEVICE[1] + km / _KM_PER_DEG_LAT]


def _events(loc, collection: str, **kwargs) -> list:
    out: list = []
    while True:
        page = loc.forecast_geofence_events(CollectionName=collection, **kwargs)
        out.extend(page["ForecastedEvents"])
        token = page.get("NextToken")
        if not token:
            return out
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """For a device moving at 60 km/h over 10 minutes, a fence 3 km away forecasts ENTER, one
    200 km away forecasts nothing and the fence holding it reports the device inside, while a
    containment check without speed forecasts only that fence, as IDLE.
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-loc-fcst-")
    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda c=collection: loc.delete_geofence_collection(CollectionName=c), _NOT_FOUND))

    near_radius_m = 500.0
    near_center_km = 3.0
    fences = {
        "district-home": {"Center": _DEVICE, "Radius": 50000.0},
        "warehouse-near": {"Center": _north(near_center_km), "Radius": near_radius_m},
        "airport-far": {"Center": _north(200.0), "Radius": near_radius_m},
    }
    for gid, circle in fences.items():
        loc.put_geofence(CollectionName=collection, GeofenceId=gid, Geometry={"Circle": circle})

    moving = {"DeviceState": {"Position": _DEVICE, "Speed": 60.0}, "TimeHorizonMinutes": 10.0,
              "DistanceUnit": "Kilometers", "SpeedUnit": "KilometersPerHour"}
    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    while True:
        events = _events(loc, collection, **moving)
        by_id = {e["GeofenceId"]: e for e in events}
        if set(by_id) == {"district-home", "warehouse-near"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60s the moving forecast named {sorted(by_id)!r}, expected district-home "
                f"and warehouse-near but not airport-far"
            )
        time.sleep(2)

    assert len(events) == 2, f"forecast held {len(events)} events, expected one per reachable fence"
    assert by_id["warehouse-near"]["EventType"] == "ENTER", (
        f"the fence ahead of the device forecast {by_id['warehouse-near']['EventType']!r}, not ENTER"
    )
    assert by_id["district-home"]["IsDeviceInGeofence"] is True, (
        f"IDLE event says IsDeviceInGeofence={by_id['district-home']['IsDeviceInGeofence']!r}"
    )
    enter = by_id["warehouse-near"]
    assert enter["IsDeviceInGeofence"] is False, (
        f"ENTER event says IsDeviceInGeofence={enter['IsDeviceInGeofence']!r}"
    )
    edge_km = near_center_km - near_radius_m / 1000.0
    assert math.isclose(enter["NearestDistance"], edge_km, abs_tol=0.15), (
        f"ENTER NearestDistance was {enter['NearestDistance']!r} km, expected about {edge_km} km"
    )

    still = _events(loc, collection, DeviceState={"Position": _DEVICE})
    still_kinds = sorted((e["GeofenceId"], e["EventType"]) for e in still)
    assert still_kinds == [("district-home", "IDLE")], (
        f"the containment check forecast {still_kinds!r}, expected only district-home IDLE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
