"""batch-put-geofence-keys-each-refusal-to-its-entry."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-geofence-keys-each-refusal-to-its-entry"
GROUP = "geofencing"
SERVICES = ["location"]

# Counter-clockwise exterior ring, closed.
_CCW = [[[151.20, -33.87], [151.22, -33.87], [151.22, -33.85], [151.20, -33.85], [151.20, -33.87]]]
# Same square, wound clockwise.
_CW = [[[151.20, -33.87], [151.20, -33.85], [151.22, -33.85], [151.22, -33.87], [151.20, -33.87]]]
# Counter-clockwise, but the ring's last vertex does not repeat its first.
_OPEN = [[[151.30, -33.87], [151.32, -33.87], [151.32, -33.85], [151.30, -33.85]]]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored_ids(loc, collection: str) -> set:
    ids, token = set(), None
    while True:
        kwargs = {"CollectionName": collection}
        if token:
            kwargs["NextToken"] = token
        page = loc.list_geofences(**kwargs)
        ids.update(e["GeofenceId"] for e in page["Entries"])
        token = page.get("NextToken")
        if not token:
            return ids


def _settled_ids(ctx, loc, collection: str, want: set) -> set:
    """The collection's ids, re-listed to a bounded deadline until they equal ``want``."""
    deadline = time.monotonic() + max(1.0, min(60.0, (ctx.time_left() or 90.0) - 30))
    held = _stored_ids(loc, collection)
    while held != want and time.monotonic() < deadline:
        time.sleep(2)
        held = _stored_ids(loc, collection)
    return held


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A batch geofence put whose refused entries sit between accepted ones names each refusal
    by its own geofence id with its own reason, and stores exactly the accepted entries.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_BatchPutGeofence.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-gfc-keyed-")
    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))

    answer = loc.batch_put_geofence(CollectionName=collection, Entries=[
        {"GeofenceId": "zone-a", "Geometry": {"Polygon": _CCW}},
        {"GeofenceId": "zone-b", "Geometry": {"Polygon": _CW}},
        {"GeofenceId": "zone-c", "Geometry": {"Circle": {"Center": [151.25, -33.86], "Radius": 250.0}}},
        {"GeofenceId": "zone-d", "Geometry": {"Polygon": _OPEN}},
    ])

    refused = {e["GeofenceId"]: e["Error"] for e in answer["Errors"]}
    assert sorted(refused) == ["zone-b", "zone-d"] and len(answer["Errors"]) == 2, (
        f"expected refusals for zone-b and zone-d only, got {answer['Errors']!r}"
    )
    expected = {
        "zone-b": "'Geometry.Polygon[0]' must be oriented counter-clockwise.",
        "zone-d": (
            "'Geometry.Polygon[0]' contains an open ring. "
            "Close the ring by ensuring the first and last positions are equal."
        ),
    }
    for gid, msg in expected.items():
        assert refused[gid].get("Code") == "ValidationError", (
            f"{gid!r} was refused with code {refused[gid].get('Code')!r}, expected ValidationError"
        )
        assert refused[gid].get("Message") == msg, (
            f"{gid!r} was refused with message {refused[gid].get('Message')!r}, expected {msg!r}"
        )

    accepted = sorted(s["GeofenceId"] for s in answer["Successes"])
    assert accepted == ["zone-a", "zone-c"], f"Successes named {accepted!r}, expected zone-a, zone-c"
    held = _settled_ids(ctx, loc, collection, {"zone-a", "zone-c"})
    assert held == {"zone-a", "zone-c"}, f"the collection stores {sorted(held)!r} after the batch"

    # Correcting only the winding of zone-b's ring makes the same id acceptable.
    fixed = loc.batch_put_geofence(CollectionName=collection, Entries=[
        {"GeofenceId": "zone-b", "Geometry": {"Polygon": _CCW}},
    ])
    assert fixed["Errors"] == [], f"the corrected zone-b was refused: {fixed['Errors']!r}"
    held = _settled_ids(ctx, loc, collection, {"zone-a", "zone-b", "zone-c"})
    assert held == {"zone-a", "zone-b", "zone-c"}, (
        f"after the correction the collection stores {sorted(held)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
