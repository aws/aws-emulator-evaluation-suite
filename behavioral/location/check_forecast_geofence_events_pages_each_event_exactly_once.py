"""forecast-geofence-events-pages-each-event-exactly-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forecast-geofence-events-pages-each-event-exactly-once"
GROUP = "geofencing"
SERVICES = ["location"]

_DEVICE_AT = [-122.3321, 47.6062]
_AROUND = [f"ring-{n}" for n in range(5)]
_ELSEWHERE = "far-away"
# With no TimeHorizonMinutes the forecast is a containment check, documented to return only IDLE
# events, one per geofence the device is inside.
_CONTAINMENT = {"Position": _DEVICE_AT}
_EVENT_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _forecast_pages(loc, collection: str) -> list[list[dict]]:
    """Every page of a containment-check forecast at two events per page."""
    pages: list[list[dict]] = []
    kwargs = {"CollectionName": collection, "DeviceState": _CONTAINMENT, "MaxResults": 2}
    while True:
        resp = loc.forecast_geofence_events(**kwargs)
        pages.append(resp["ForecastedEvents"])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 20, f"forecast paging did not end after {len(pages)} pages"
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A containment-check ForecastGeofenceEvents at MaxResults=2 pages through one IDLE event per
    geofence holding the device, each exactly once with a UUID EventId, ending with no NextToken.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_ForecastGeofenceEvents.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-fcpage-")
    loc.create_geofence_collection(
        CollectionName=collection,
        Description="sim2real forecast paging",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: loc.delete_geofence_collection(CollectionName=collection),
            "ResourceNotFoundException",
        )
    )

    # Concentric circles all hold the device; one circle tens of kilometres off holds nothing.
    entries = [
        {"GeofenceId": fid, "Geometry": {"Circle": {"Center": _DEVICE_AT, "Radius": 300.0 * (n + 1)}}}
        for n, fid in enumerate(_AROUND)
    ]
    entries.append(
        {"GeofenceId": _ELSEWHERE, "Geometry": {"Circle": {"Center": [-121.50, 47.20], "Radius": 300.0}}}
    )
    put = loc.batch_put_geofence(CollectionName=collection, Entries=entries)
    assert put["Errors"] == [], f"BatchPutGeofence reported errors: {put['Errors']!r}"

    # A forecast evaluates only geofences the collection has finished storing.
    want = sorted(e["GeofenceId"] for e in entries)
    ready_by = time.monotonic() + 120
    while True:
        listed = loc.list_geofences(CollectionName=collection)["Entries"]
        active = sorted(g["GeofenceId"] for g in listed if g["Status"] == "ACTIVE")
        if active == want:
            break
        assert time.monotonic() < ready_by, f"only {active!r} of {want!r} became ACTIVE"
        time.sleep(2)

    deadline = time.monotonic() + 120
    while True:
        pages = _forecast_pages(loc, collection)
        events = [e for page in pages for e in page]
        fence_ids = [e["GeofenceId"] for e in events]
        assert len(fence_ids) == len(set(fence_ids)), f"a geofence's event repeated across {fence_ids!r}"
        if sorted(fence_ids) == _AROUND:
            break
        if time.monotonic() >= deadline:
            whole = loc.forecast_geofence_events(CollectionName=collection, DeviceState=_CONTAINMENT)
            raise AssertionError(
                f"forecast pages never held one event per {_AROUND!r}: pages "
                f"{[[e['GeofenceId'] for e in p] for p in pages]!r}, unpaged "
                f"{[e['GeofenceId'] for e in whole['ForecastedEvents']]!r} token {whole.get('NextToken')!r}"
            )
        time.sleep(2)

    assert all(len(page) <= 2 for page in pages), (
        f"a page exceeded MaxResults=2: {[len(p) for p in pages]!r}"
    )
    assert {e["EventType"] for e in events} == {"IDLE"}, (
        f"a containment check forecast {sorted({e['EventType'] for e in events})!r}, expected only IDLE"
    )
    assert all(e["IsDeviceInGeofence"] for e in events), (
        f"an event reported the device outside its geofence: {events!r}"
    )
    event_ids = [e["EventId"] for e in events]
    malformed = [i for i in event_ids if not (isinstance(i, str) and _EVENT_ID.fullmatch(i))]
    assert not malformed, f"{len(malformed)} of {len(event_ids)} EventIds are not UUIDs: {malformed!r}"
    assert len(event_ids) == len(set(event_ids)), f"an EventId repeated across pages: {event_ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
