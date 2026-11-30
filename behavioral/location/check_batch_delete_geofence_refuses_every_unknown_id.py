"""batch-delete-geofence-refuses-every-unknown-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-geofence-refuses-every-unknown-id"
GROUP = "geofencing"
SERVICES = ["location"]

_SQUARE = [[[13.40, 52.52], [13.41, 52.52], [13.41, 52.53], [13.40, 52.53], [13.40, 52.52]]]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_code(fn) -> str:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A batch geofence delete naming only ids the collection never stored answers 200 with one
    refusal per id and leaves the stored geofence; naming the stored id then deletes it.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_BatchDeleteGeofence.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-gfc-erase-")
    loc.create_geofence_collection(CollectionName=collection, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))

    stored = "depot-mitte"
    put = loc.put_geofence(CollectionName=collection, GeofenceId=stored,
                           Geometry={"Polygon": _SQUARE})
    assert put["GeofenceId"] == stored, (
        f"PutGeofence answered geofence id {put['GeofenceId']!r}, expected {stored!r}"
    )
    deadline = time.monotonic() + max(1.0, min(60.0, (ctx.time_left() or 90.0) - 30))
    while stored not in _stored_ids(loc, collection) and time.monotonic() < deadline:
        time.sleep(2)
    assert stored in _stored_ids(loc, collection), (
        f"the collection never listed the stored geofence {stored!r}"
    )

    ghosts = ["depot-wedding", "depot-pankow"]
    answer = loc.batch_delete_geofence(CollectionName=collection, GeofenceIds=ghosts)
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the all-unknown delete answered HTTP {status!r}, expected 200"
    refused = {e["GeofenceId"]: e["Error"] for e in answer["Errors"]}
    assert sorted(refused) == sorted(ghosts) and len(answer["Errors"]) == len(ghosts), (
        f"expected one refusal per id {sorted(ghosts)!r}, got {answer['Errors']!r}"
    )
    for gid, err in refused.items():
        assert err.get("Code") == "ResourceNotFoundError", (
            f"geofence {gid!r} was refused with code {err.get('Code')!r}"
        )
        assert err.get("Message") == f"Geofence not found: {gid}.", (
            f"geofence {gid!r} was refused with message {err.get('Message')!r}"
        )

    left = _stored_ids(loc, collection)
    assert left == {stored}, f"after the refused delete the collection holds {sorted(left)!r}"

    erased = loc.batch_delete_geofence(CollectionName=collection, GeofenceIds=[stored])
    assert erased["Errors"] == [], f"deleting the stored geofence was refused: {erased['Errors']!r}"
    code = _error_code(lambda: loc.get_geofence(CollectionName=collection, GeofenceId=stored))
    assert code == "ResourceNotFoundException", (
        f"reading the deleted geofence answered {code!r}, expected ResourceNotFoundException"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
