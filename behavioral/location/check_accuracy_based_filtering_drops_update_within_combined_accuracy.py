"""accuracy-based-filtering-drops-update-within-combined-accuracy."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "accuracy-based-filtering-drops-update-within-combined-accuracy"
GROUP = "tracker-filtering"
SERVICES = ["location"]

_START = (-71.0589, 42.3601)
_M_PER_DEG_LAT = 111_320.0
_DEVICE = "survey-van-3"


def _north_of(metres):
    """[lon, lat] of a point ``metres`` due north of the start point."""
    lon, lat = _START
    return [lon, lat + metres / _M_PER_DEG_LAT]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes mean the resource is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _latency(observe, budget_s, poll_s=1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the stored position never appeared in the history in {budget_s:.0f}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s, factor=3.0, floor_s=10.0, poll_s=1.0):
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _stamp(seconds):
    return dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc)


def _send(loc, tracker, sample_time, position, accuracy_m):
    out = loc.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{"DeviceId": _DEVICE, "SampleTime": sample_time, "Position": position,
                  "Accuracy": {"Horizontal": accuracy_m}}],
    )
    assert out["Errors"] == [], f"the position update was refused: {out['Errors']!r}"


def _stored_seconds(loc, tracker):
    """Epoch seconds of every sample the tracker stored for the device, sorted."""
    found, token = [], None
    while True:
        page = loc.get_device_position_history(
            TrackerName=tracker, DeviceId=_DEVICE, **({"NextToken": token} if token else {})
        )
        found.extend(round(p["SampleTime"].timestamp()) for p in page["DevicePositions"])
        token = page.get("NextToken")
        if not token:
            return sorted(found)


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """On an AccuracyBased tracker an update that moved less than the two horizontal accuracies
    combined (45 m against 50 m + 5 m) is not stored, though it moved over 30 m and 40 s; one that
    moved further than that is.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_BatchUpdateDevicePosition.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-accfilt-")

    loc.create_tracker(TrackerName=tracker, PositionFiltering="AccuracyBased",
                       Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))
    described = loc.describe_tracker(TrackerName=tracker)
    assert described["PositionFiltering"] == "AccuracyBased", (
        f"the tracker reports filtering {described['PositionFiltering']!r}, expected 'AccuracyBased'"
    )

    base = int(time.time()) - 300
    first, dropped, kept = base, base + 40, base + 80

    _send(loc, tracker, _stamp(first), _north_of(0.0), 5.0)
    latency, history = _latency(lambda: _stored_seconds(loc, tracker),
                                budget_s=min(120.0, (ctx.time_left() or 360.0) / 3))
    assert history == [first], f"after the first update the history held samples {history!r}"

    _send(loc, tracker, _stamp(dropped), _north_of(45.0), 50.0)
    leaked = _absent_for(lambda: [s for s in _stored_seconds(loc, tracker) if s == dropped], latency)
    assert leaked == [], (
        f"the update 45 m away within the combined 55 m accuracy was stored {len(leaked)} time(s)"
    )

    _send(loc, tracker, _stamp(kept), _north_of(120.0), 5.0)
    def with_kept():
        stored = _stored_seconds(loc, tracker)
        return stored if kept in stored else []

    _, final = _latency(with_kept, budget_s=min(120.0, (ctx.time_left() or 240.0) / 2))
    assert final == [first, kept], (
        f"stored samples were {[s - base for s in final]!r} s after the first, expected [0, 80]"
    )

    latest = loc.get_device_position(TrackerName=tracker, DeviceId=_DEVICE)
    assert round(latest["SampleTime"].timestamp()) == kept, (
        f"the latest position is the sample {round(latest['SampleTime'].timestamp()) - base!r} s "
        "after the first, expected 80"
    )
    assert abs(latest["Position"][1] - _north_of(120.0)[1]) < 1e-6, (
        f"the latest position is {latest['Position']!r}, expected {_north_of(120.0)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
