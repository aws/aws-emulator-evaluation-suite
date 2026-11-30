"""batch-get-device-position-omits-unknown-beside-known."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-device-position-omits-unknown-beside-known"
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


def _listed(loc, tracker: str) -> dict:
    """Every device ListDevicePositions reports for the tracker, by id."""
    found, token = {}, None
    while True:
        kwargs = {"TrackerName": tracker}
        if token:
            kwargs["NextToken"] = token
        page = loc.list_device_positions(**kwargs)
        for entry in page["Entries"]:
            found[entry["DeviceId"]] = entry
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch position read mixing reported devices with one that never reported serves each
    reported device the position and properties it reported and leaves the unknown id out,
    with no errors.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_BatchGetDevicePosition.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-trk-mixed-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    stamp = datetime.datetime.now(datetime.timezone.utc)
    reported = {
        "van-alpha": [-73.9857, 40.7484],
        "van-bravo": [2.2945, 48.8584],
    }
    sent = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": dev, "SampleTime": stamp, "Position": pos,
         "PositionProperties": {"route": dev.split("-")[1]}}
        for dev, pos in reported.items()
    ])
    assert sent["Errors"] == [], f"the setup positions were refused: {sent['Errors']!r}"

    deadline = time.monotonic() + max(1.0, min(60.0, (ctx.time_left() or 90.0) - 30))
    listed = _listed(loc, tracker)
    while set(listed) != set(reported) and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed(loc, tracker)
    assert set(listed) == set(reported), (
        f"the tracker lists devices {sorted(listed)!r}, expected {sorted(reported)!r}"
    )

    unknown = "van-charlie"
    asked = ["van-alpha", unknown, "van-bravo"]
    deadline = time.monotonic() + max(1.0, min(60.0, (ctx.time_left() or 90.0) - 30))
    answer = loc.batch_get_device_position(TrackerName=tracker, DeviceIds=asked)
    while (len(answer["DevicePositions"]) < len(reported)
           and time.monotonic() < deadline):
        time.sleep(2)
        answer = loc.batch_get_device_position(TrackerName=tracker, DeviceIds=asked)
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the mixed batch answered HTTP {status!r}, expected 200"

    served = {p["DeviceId"]: p for p in answer["DevicePositions"]}
    assert sorted(served) == sorted(reported), (
        f"positions came back for {sorted(served)!r}, expected {sorted(reported)!r}"
    )
    for dev, pos in reported.items():
        assert served[dev]["Position"] == pos, (
            f"device {dev!r} was served position {served[dev]['Position']!r}, expected {pos!r}"
        )
        want_props = {"route": dev.split("-")[1]}
        assert served[dev].get("PositionProperties") == want_props, (
            f"device {dev!r} was served properties {served[dev].get('PositionProperties')!r}, "
            f"expected {want_props!r}"
        )

    assert answer["Errors"] == [], (
        f"the batch beside reported devices carried per-entry errors: {answer['Errors']!r}"
    )

    assert unknown not in _listed(loc, tracker), (
        "the unknown device id appears in ListDevicePositions after the read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
