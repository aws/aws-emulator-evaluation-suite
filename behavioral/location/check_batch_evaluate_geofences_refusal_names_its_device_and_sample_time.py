"""batch-evaluate-geofences-refusal-names-its-device-and-sample-time."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluate-geofences-refusal-names-its-device-and-sample-time"
GROUP = "geofencing"
SERVICES = ["location"]

_SQUARE = [[[2.33, 48.85], [2.36, 48.85], [2.36, 48.87], [2.33, 48.87], [2.33, 48.85]]]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _ms_ago(ms: int) -> dt.datetime:
    """The UTC instant ``ms`` milliseconds before now, truncated to whole milliseconds."""
    t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(milliseconds=ms)
    return t.replace(microsecond=(t.microsecond // 1000) * 1000)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """In a mixed evaluation batch only the invalid update is refused, and its error names that
    update's own device and sample time, even beside a valid update of the same device.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_BatchEvaluateGeofences.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-location-mixed-")
    loc.create_geofence_collection(
        CollectionName=collection, Tags={"sim2real": "batch-evaluate-mixed"}
    )
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))
    loc.put_geofence(CollectionName=collection, GeofenceId="square", Geometry={"Polygon": _SQUARE})

    early, bad, late, other = _ms_ago(4000), _ms_ago(3000), _ms_ago(2000), _ms_ago(1000)
    answer = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": "van-1", "Position": [2.34, 48.86], "SampleTime": early},
        {"DeviceId": "van-1", "Position": [2.34, -91.25], "SampleTime": bad},
        {"DeviceId": "van-1", "Position": [2.35, 48.86], "SampleTime": late},
        {"DeviceId": "van-2", "Position": [2.35, 48.86], "SampleTime": other},
    ])
    errors = answer["Errors"]
    assert len(errors) == 1, f"expected exactly the one invalid update refused, got {errors!r}"
    only = errors[0]
    assert only["DeviceId"] == "van-1", f"the refusal named device {only['DeviceId']!r}, sent 'van-1'"
    assert only["SampleTime"] == bad, (
        f"the refusal carried sample time {only['SampleTime']!r}; the invalid update was sent at "
        f"{bad!r}, its valid siblings at {early!r} and {late!r}"
    )
    assert (only["Error"]["Code"], only["Error"]["Message"]) == (
        "ValidationError", "latitude range should be between -90 and 90 degrees"
    ), f"the invalid latitude was refused as {only['Error']!r}"

    retry = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": "van-1", "Position": [2.34, 48.86], "SampleTime": _ms_ago(0)},
    ])
    assert retry.get("Errors", []) == [], (
        f"the same device's in-range update was refused on its own: {retry!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
