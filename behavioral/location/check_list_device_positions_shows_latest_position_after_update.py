"""list-device-positions-shows-latest-position-after-update."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-device-positions-shows-latest-position-after-update"
GROUP = "tracking"
SERVICES = ["location"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(loc, tracker: str) -> dict[str, list[dict]]:
    """Every ListDevicePositions entry, one per page, grouped by device id."""
    by_device: dict[str, list[dict]] = {}
    kwargs = {"TrackerName": tracker, "MaxResults": 1}
    for _ in range(20):
        resp = loc.list_device_positions(**kwargs)
        assert len(resp["Entries"]) <= 1, f"a MaxResults=1 page held {resp['Entries']!r}"
        for entry in resp["Entries"]:
            by_device.setdefault(entry["DeviceId"], []).append(entry)
        if not resp.get("NextToken"):
            return by_device
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError(f"ListDevicePositions kept paging; saw {sorted(by_device)!r}")


def _converge(loc, tracker: str, want: dict[str, list[float]]) -> dict[str, list[dict]]:
    deadline = time.monotonic() + 90
    while True:
        listed = _listed(loc, tracker)
        got = {dev: [e["Position"] for e in rows] for dev, rows in listed.items()}
        if got == {dev: [pos] for dev, pos in want.items()}:
            return listed
        assert time.monotonic() < deadline, f"listing never reached {want!r}; last saw {got!r}"
        time.sleep(2)


def _update(loc, tracker: str, device: str, when, position: list[float]) -> None:
    upd = loc.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{"DeviceId": device, "SampleTime": when, "Position": position}],
    )
    assert upd["Errors"] == [], f"BatchUpdateDevicePosition reported {upd['Errors']!r}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListDevicePositions lists a device written just before with its newest position only, one
    entry per device across MaxResults=1 pages, and a later update replaces the listed position.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_ListDevicePositions.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-trklist-")
    loc.create_tracker(
        TrackerName=tracker,
        PositionFiltering="AccuracyBased",
        Description="sim2real last known position listing",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: loc.delete_tracker(TrackerName=tracker), "ResourceNotFoundException")
    )

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    t0 = now - datetime.timedelta(minutes=15)
    van, bike = "van-1", "bike-2"
    _update(loc, tracker, van, t0, [-122.35, 47.62])
    _update(loc, tracker, bike, t0 + datetime.timedelta(minutes=1), [-122.31, 47.58])
    _converge(loc, tracker, {van: [-122.35, 47.62], bike: [-122.31, 47.58]})

    moved = [-122.10, 47.75]
    moved_at = t0 + datetime.timedelta(minutes=5)
    _update(loc, tracker, van, moved_at, moved)
    listed = _converge(loc, tracker, {van: moved, bike: [-122.31, 47.58]})

    sample = listed[van][0]["SampleTime"]
    assert sample == moved_at, (
        f"the van's listed SampleTime was {sample!r}, expected the newest update's {moved_at!r}"
    )

    kept = [[-122.35, 47.62], moved]
    deadline = time.monotonic() + 90
    while True:
        history = loc.get_device_position_history(TrackerName=tracker, DeviceId=van)
        trail = [p["Position"] for p in history["DevicePositions"]]
        if trail == kept:
            break
        assert time.monotonic() < deadline, f"the van's history is {trail!r}, expected {kept!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
