"""batch-update-device-position-every-entry-refused-answers-ok."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-device-position-every-entry-refused-answers-ok"
GROUP = "tracking"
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


def _listed_devices(loc, tracker: str) -> list[str]:
    ids: list[str] = []
    for page in loc.get_paginator("list_device_positions").paginate(TrackerName=tracker):
        ids.extend(entry["DeviceId"] for entry in page["Entries"])
    return ids


def _first_listing(loc, tracker: str, budget_s: float = 60.0):
    """``(seconds, ids)`` until the tracker lists any device: the control's visibility latency."""
    start = time.monotonic()
    while True:
        ids = _listed_devices(loc, tracker)
        if ids:
            return time.monotonic() - start, ids
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the accepted update never appeared in the listing in {budget_s}s")
        time.sleep(1)


def _strays_over(loc, tracker: str, allowed: str, window_s: float) -> list[str]:
    """Every listed device other than ``allowed`` seen across ``window_s`` seconds."""
    deadline = time.monotonic() + window_s
    seen: list[str] = []
    while True:
        seen.extend(d for d in _listed_devices(loc, tracker) if d != allowed)
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A position batch whose every entry is out of range still answers 200, naming each refused
    device with its reason, and stores nothing; a legal edge position on the same tracker is stored.

    Reference: https://docs.aws.amazon.com/location/previous/APIReference/API_BatchUpdateDevicePosition.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-trk-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    when = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    east_of_range, north_of_range = "unit-east-181", "unit-north-91"
    answer = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": east_of_range, "SampleTime": when, "Position": [181.0, 10.0]},
        {"DeviceId": north_of_range, "SampleTime": when, "Position": [10.0, 91.0]},
    ])
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch refusing every entry answered HTTP {status!r}, expected 200"

    refused = {e["DeviceId"]: e for e in answer["Errors"]}
    assert sorted(refused) == sorted([east_of_range, north_of_range]), (
        f"Errors named devices {sorted(refused)!r}, expected both entries of the batch"
    )
    reasons = {d: (e["Error"]["Code"], e["Error"]["Message"]) for d, e in refused.items()}
    assert reasons[east_of_range] == (
        "ValidationError", "longitude must be between -180 and 180 degrees"
    ), f"the longitude 181 entry was refused with {reasons[east_of_range]!r}"
    assert reasons[north_of_range] == (
        "ValidationError", "latitude must be between -90 and 90 degrees"
    ), f"the latitude 91 entry was refused with {reasons[north_of_range]!r}"
    for device, entry in refused.items():
        assert entry["SampleTime"] == when, (
            f"the error for {device!r} carried SampleTime {entry['SampleTime']!r}, not the sent {when!r}"
        )

    # The legal neighbour of both refused values: the inclusive edges of each range.
    edge = "unit-edge"
    control = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": edge, "SampleTime": when, "Position": [180.0, 90.0]},
    ])
    assert control["Errors"] == [], f"the edge position [180, 90] was refused: {control['Errors']!r}"
    latency, listed = _first_listing(loc, tracker)
    assert listed == [edge], f"the tracker listed {listed!r}, expected only {edge!r}"
    stored = loc.get_device_position(TrackerName=tracker, DeviceId=edge)
    assert stored["Position"] == [180.0, 90.0], (
        f"the edge device reads back at {stored['Position']!r}, expected [180.0, 90.0]"
    )

    strays = _strays_over(loc, tracker, edge, max(10.0, 3 * latency))
    assert strays == [], f"refused devices appeared in the tracker listing: {sorted(set(strays))!r}"
    try:
        found = loc.get_device_position(TrackerName=tracker, DeviceId=east_of_range)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a refused device has a stored position: {found['Position']!r}")
    assert got == ("ResourceNotFoundException", "records not found for given deviceId"), (
        f"reading a refused device's position answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
