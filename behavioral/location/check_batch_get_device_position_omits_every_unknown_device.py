"""batch-get-device-position-omits-every-unknown-device."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-device-position-omits-every-unknown-device"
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


def _poll_positions(loc, tracker: str, device_ids: list[str], want: int, budget_s: float):
    """BatchGetDevicePosition until ``want`` positions come back or the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = loc.batch_get_device_position(TrackerName=tracker, DeviceIds=device_ids)
        if len(answer["DevicePositions"]) >= want or time.monotonic() > deadline:
            return answer
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch position read naming only devices that never reported answers 200 with no
    positions and no per-device errors; once one of them reports, the same read serves it.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_BatchGetDevicePosition.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-trk-unknown-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    ghosts = ["courier-north-07", "courier-south-11"]
    answer = loc.batch_get_device_position(TrackerName=tracker, DeviceIds=ghosts)
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the all-unknown batch answered HTTP {status!r}, expected 200"
    assert answer["DevicePositions"] == [], (
        f"devices that never reported came back with positions: {answer['DevicePositions']!r}"
    )
    assert answer["Errors"] == [], (
        f"devices that never reported were refused per entry: {answer['Errors']!r}"
    )

    loc.batch_update_device_position(TrackerName=tracker, Updates=[{
        "DeviceId": ghosts[0],
        "SampleTime": datetime.datetime.now(datetime.timezone.utc),
        "Position": [-122.3321, 47.6062],
    }])
    budget = max(1.0, min(60.0, (ctx.time_left() or 90.0) - 30))
    later = _poll_positions(loc, tracker, ghosts, 1, budget)
    served = [p["DeviceId"] for p in later["DevicePositions"]]
    assert served == [ghosts[0]], (
        f"after one device reported, the read served {served!r}, expected [{ghosts[0]!r}]"
    )
    assert later["DevicePositions"][0]["Position"] == [-122.3321, 47.6062], (
        f"the served position was {later['DevicePositions'][0]['Position']!r}"
    )
    assert later["Errors"] == [], (
        f"the device that never reported was refused once its neighbour had: {later['Errors']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
