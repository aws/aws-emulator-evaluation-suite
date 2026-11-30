"""batch-delete-geofence-reports-missing-id-and-deletes-the-rest."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-geofence-reports-missing-id-and-deletes-the-rest"
GROUP = "geofencing"
SERVICES = ["location"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _square(lon: float, lat: float) -> dict:
    """A closed counter-clockwise square of 0.01 degrees with its south-west corner at lon, lat."""
    ring = [[lon, lat], [lon + 0.01, lat], [lon + 0.01, lat + 0.01], [lon, lat + 0.01], [lon, lat]]
    return {"Polygon": [ring]}


def _active_ids(loc, collection: str) -> set[str]:
    ids: set[str] = set()
    for page in loc.get_paginator("list_geofences").paginate(CollectionName=collection):
        ids.update(g["GeofenceId"] for g in page["Entries"] if g["Status"] == "ACTIVE")
    return ids


def _until_active(loc, collection: str, want: set[str], budget_s: float = 60.0) -> set[str]:
    """The collection's ACTIVE geofence ids, polled until they equal ``want`` or time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _active_ids(loc, collection)
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _lookup(loc, collection: str, geofence: str):
    """``(code, message)`` of reading ``geofence``; a successful read raises."""
    try:
        found = loc.get_geofence(CollectionName=collection, GeofenceId=geofence)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"geofence {geofence!r} is still readable with status {found['Status']!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a batch that names one geofence the collection lacks reports only that id, and
    every other named geofence is gone while the unnamed one stays.

    Reference: https://docs.aws.amazon.com/location/previous/APIReference/API_BatchDeleteGeofence.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-gfc-")
    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))

    dock, gate, yard, absent = "dock", "gate", "yard", "never-created"
    put = loc.batch_put_geofence(CollectionName=collection, Entries=[
        {"GeofenceId": dock, "Geometry": _square(-122.40, 37.70)},
        {"GeofenceId": gate, "Geometry": _square(-122.30, 37.70)},
        {"GeofenceId": yard, "Geometry": _square(-122.20, 37.70)},
    ])
    assert put["Errors"] == [], f"creating the geofences was refused: {put['Errors']!r}"
    listed = _until_active(loc, collection, {dock, gate, yard})
    assert listed == {dock, gate, yard}, f"before the delete the collection lists {sorted(listed)!r}"

    answer = loc.batch_delete_geofence(CollectionName=collection,
                                       GeofenceIds=[dock, absent, yard])
    errors = [(e["GeofenceId"], e["Error"]["Code"], e["Error"]["Message"]) for e in answer["Errors"]]
    assert errors == [(absent, "ResourceNotFoundError", f"Geofence not found: {absent}.")], (
        f"Errors held {errors!r}, expected one not-found entry for {absent!r}"
    )

    remaining = _until_active(loc, collection, {gate})
    assert remaining == {gate}, f"after the delete the collection lists {sorted(remaining)!r}"
    assert _lookup(loc, collection, dock) == ("ResourceNotFoundException",
                                              f"Geofence not found: {dock}."), "dock still readable"
    assert _lookup(loc, collection, yard) == ("ResourceNotFoundException",
                                              f"Geofence not found: {yard}."), "yard still readable"
    kept = loc.get_geofence(CollectionName=collection, GeofenceId=gate)
    assert kept["Geometry"] == _square(-122.30, 37.70), (
        f"the untouched geofence now has geometry {kept['Geometry']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
