"""batch-delete-device-position-history-accepts-unknown-devices."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-device-position-history-accepts-unknown-devices"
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


def _served(loc, tracker: str, devices: list[str]) -> list:
    answer = loc.batch_get_device_position(TrackerName=tracker, DeviceIds=devices)
    return sorted(p["DeviceId"] for p in answer["DevicePositions"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting position history for devices that never reported answers 200 with no errors,
    and beside a reported device the same call erases only that device's history.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_BatchDeleteDevicePositionHistory.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-trk-erase-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    ghosts = ["meter-0001", "meter-0002"]
    answer = loc.batch_delete_device_position_history(TrackerName=tracker, DeviceIds=ghosts)
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the all-unknown delete answered HTTP {status!r}, expected 200"
    assert answer["Errors"] == [], (
        f"deleting history of devices that never reported was refused: {answer['Errors']!r}"
    )

    erased, kept = "meter-0003", "meter-0004"
    stamp = datetime.datetime.now(datetime.timezone.utc)
    loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": erased, "SampleTime": stamp, "Position": [-0.1276, 51.5072]},
        {"DeviceId": kept, "SampleTime": stamp, "Position": [-0.1410, 51.5014]},
    ])
    both = sorted([erased, kept])
    deadline = time.monotonic() + max(1.0, min(60.0, (ctx.time_left() or 120.0) - 60))
    while _served(loc, tracker, both) != both and time.monotonic() < deadline:
        time.sleep(2)
    seen = _served(loc, tracker, both)
    assert seen == both, f"the reported devices served {seen!r}, expected {both!r}"

    mixed = loc.batch_delete_device_position_history(
        TrackerName=tracker, DeviceIds=[ghosts[0], erased]
    )
    assert mixed["Errors"] == [], (
        f"deleting one reported and one unknown device was refused: {mixed['Errors']!r}"
    )

    deadline = time.monotonic() + max(1.0, min(60.0, (ctx.time_left() or 90.0) - 30))
    while _served(loc, tracker, both) != [kept] and time.monotonic() < deadline:
        time.sleep(2)
    left = _served(loc, tracker, both)
    assert left == [kept], (
        f"after the delete the tracker serves {left!r}, expected only [{kept!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
