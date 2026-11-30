"""batch-evaluate-geofences-rejects-every-out-of-range-position."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluate-geofences-rejects-every-out-of-range-position"
GROUP = "geofencing"
SERVICES = ["location"]

_FENCE = [[[-104.99, 39.73], [-104.97, 39.73], [-104.97, 39.75], [-104.99, 39.75], [-104.99, 39.73]]]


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


def _sample_time(offset_s: int) -> dt.datetime:
    """A UTC sample time ``offset_s`` seconds before now, at millisecond precision."""
    now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=offset_s)
    return now.replace(microsecond=(now.microsecond // 1000) * 1000)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A position evaluation whose every update lies off the globe still answers the call,
    listing each update as refused with its coordinate's range message.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_BatchEvaluateGeofences.html
    """
    loc = ctx.client("location")
    collection = ctx.unique_name("sim2real-behav-location-eval-")
    loc.create_geofence_collection(
        CollectionName=collection, Tags={"sim2real": "batch-evaluate-out-of-range"}
    )
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))
    put = loc.put_geofence(CollectionName=collection, GeofenceId="downtown",
                           Geometry={"Polygon": _FENCE})
    assert put["GeofenceId"] == "downtown", f"PutGeofence answered id {put['GeofenceId']!r}"

    control = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": "courier-ok", "Position": [-104.98, 39.74], "SampleTime": _sample_time(3)},
    ])
    assert control.get("Errors", []) == [], (
        f"an in-range position was refused: {control!r}"
    )

    lon_time, lat_time = _sample_time(2), _sample_time(1)
    refused = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": "courier-east", "Position": [181.5, 39.74], "SampleTime": lon_time},
        {"DeviceId": "courier-north", "Position": [-104.98, 90.5], "SampleTime": lat_time},
    ])
    by_device = {e["DeviceId"]: e for e in refused["Errors"]}
    assert len(refused["Errors"]) == 2 and set(by_device) == {"courier-east", "courier-north"}, (
        f"expected both updates refused, one entry each, got {refused['Errors']!r}"
    )
    east = by_device["courier-east"]
    assert (east["Error"]["Code"], east["Error"]["Message"]) == (
        "ValidationError", "longitude range should be between -180 and 180 degrees"
    ), f"the off-range longitude was refused as {east['Error']!r}"
    assert east["SampleTime"] == lon_time, (
        f"the longitude refusal carried sample time {east['SampleTime']!r}, sent {lon_time!r}"
    )
    north = by_device["courier-north"]
    assert (north["Error"]["Code"], north["Error"]["Message"]) == (
        "ValidationError", "latitude range should be between -90 and 90 degrees"
    ), f"the off-range latitude was refused as {north['Error']!r}"
    assert north["SampleTime"] == lat_time, (
        f"the latitude refusal carried sample time {north['SampleTime']!r}, sent {lat_time!r}"
    )

    fence = loc.get_geofence(CollectionName=collection, GeofenceId="downtown")
    assert fence["Status"] == "ACTIVE", (
        f"the collection's geofence read {fence['Status']!r} after the refused batch, expected ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
