"""forecast-geofence-events-separates-containment-from-approach."""
from __future__ import annotations

import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forecast-geofence-events-separates-containment-from-approach"
GROUP = "geofence-forecast"
SERVICES = ["location"]

_ORIGIN = [-122.335, 47.608]
_KM_PER_DEG_LAT = 111.32


def _east_of(origin, km):
    """A point ``km`` kilometres due east of ``origin`` ([lon, lat])."""
    lon, lat = origin
    return [lon + km / (_KM_PER_DEG_LAT * math.cos(math.radians(lat))), lat]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_active(loc, collection, fence_id, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = loc.get_geofence(CollectionName=collection, GeofenceId=fence_id)["Status"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"geofence {fence_id!r} still {status!r} after {budget_s}s")
        time.sleep(1)


def _events(loc, collection, **kwargs):
    out = []
    token = None
    while True:
        page = loc.forecast_geofence_events(
            CollectionName=collection, **kwargs, **({"NextToken": token} if token else {})
        )
        out.extend(page["ForecastedEvents"])
        token = page.get("NextToken")
        if not token:
            return out, page


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A stationary device inside a fence gets only IDLE for it; a moving one gets EXIT for that
    fence and ENTER for a fence within reach, none for one beyond reach, distances in the unit asked.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_ForecastGeofenceEvents.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-fcst-")

    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                  "ResourceNotFoundException")
    )

    fences = {
        "home-yard": {"Center": _ORIGIN, "Radius": 500},
        "east-gate": {"Center": _east_of(_ORIGIN, 2.0), "Radius": 200},
        "remote-site": {"Center": _east_of(_ORIGIN, 60.0), "Radius": 200},
    }
    for fence_id, circle in fences.items():
        loc.put_geofence(CollectionName=collection, GeofenceId=fence_id,
                         Geometry={"Circle": circle}, GeofenceProperties={"label": fence_id})
    for fence_id in fences:
        _wait_active(loc, collection, fence_id)

    still, _ = _events(loc, collection, DeviceState={"Position": _ORIGIN})
    still_view = sorted((e["GeofenceId"], e["EventType"], e["IsDeviceInGeofence"]) for e in still)
    assert still_view == [("home-yard", "IDLE", True)], (
        f"containment check at the yard centre returned {still_view!r}, expected only IDLE for home-yard"
    )

    # 60 km/h for 5 minutes reaches 5 km: the 500 m yard and the gate 1.8 km away, not the 60 km site.
    moving, page = _events(
        loc, collection, DeviceState={"Position": _ORIGIN, "Speed": 60.0}, TimeHorizonMinutes=5.0,
    )
    by_fence = {e["GeofenceId"]: e for e in moving}
    assert sorted(by_fence) == ["east-gate", "home-yard"], (
        f"moving forecast named fences {sorted(by_fence)!r}, expected east-gate and home-yard"
    )
    assert len(moving) == 2, f"moving forecast returned {len(moving)} events, expected 2: {moving!r}"
    assert by_fence["home-yard"]["EventType"] == "EXIT", (
        f"home-yard event was {by_fence['home-yard']['EventType']!r}, expected EXIT"
    )
    assert by_fence["east-gate"]["EventType"] == "ENTER", (
        f"east-gate event was {by_fence['east-gate']['EventType']!r}, expected ENTER"
    )
    assert by_fence["east-gate"]["IsDeviceInGeofence"] is False, (
        f"east-gate IsDeviceInGeofence was {by_fence['east-gate']['IsDeviceInGeofence']!r}"
    )
    assert by_fence["east-gate"].get("GeofenceProperties") == {"label": "east-gate"}, (
        f"east-gate event carried properties {by_fence['east-gate'].get('GeofenceProperties')!r}"
    )
    assert (page["DistanceUnit"], page["SpeedUnit"]) == ("Kilometers", "KilometersPerHour"), (
        f"default units were {(page['DistanceUnit'], page['SpeedUnit'])!r}"
    )
    gate_km = by_fence["east-gate"]["NearestDistance"]
    assert 1.7 <= gate_km <= 1.9, f"east-gate NearestDistance was {gate_km!r} km, expected about 1.8"

    imperial, imperial_page = _events(
        loc, collection, DeviceState={"Position": _ORIGIN, "Speed": 37.0}, TimeHorizonMinutes=5.0,
        DistanceUnit="Miles", SpeedUnit="MilesPerHour",
    )
    imperial_by_fence = {e["GeofenceId"]: e for e in imperial}
    assert sorted(imperial_by_fence) == ["east-gate", "home-yard"], (
        f"imperial forecast named fences {sorted(imperial_by_fence)!r}, expected east-gate and home-yard"
    )
    gate_mi = imperial_by_fence["east-gate"]["NearestDistance"]
    assert (imperial_page["DistanceUnit"], imperial_page["SpeedUnit"]) == ("Miles", "MilesPerHour"), (
        f"imperial units came back as {(imperial_page['DistanceUnit'], imperial_page['SpeedUnit'])!r}"
    )
    assert abs(gate_mi * 1.609344 - gate_km) <= 0.01, (
        f"east-gate distance {gate_mi!r} mi does not convert to the {gate_km!r} km reported in kilometres"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
