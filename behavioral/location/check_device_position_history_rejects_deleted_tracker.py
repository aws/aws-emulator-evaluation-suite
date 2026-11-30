"""device-position-history-rejects-deleted-tracker."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-position-history-rejects-deleted-tracker"
GROUP = "tracking"
SERVICES = ["location"]

_POSITION = [-122.33, 47.60]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo()`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) a refused call raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _assert_tracker_not_found(got: tuple, tracker: str, what: str) -> None:
    """The refusal is ResourceNotFoundException naming the missing tracker; the run-specific name is
    replaced by a placeholder so the stable text compares exactly."""
    code, message = got
    stable = (code, message.replace(tracker, "<tracker>"))
    assert stable == ("ResourceNotFoundException", "Tracker not found: <tracker>."), (
        f"{what} gave {stable!r}"
    )


def _history(loc, tracker: str, device: str) -> list:
    return loc.get_device_position_history(TrackerName=tracker, DeviceId=device)["DevicePositions"]


def _wait_history(loc, tracker: str, device: str, budget_s: float = 60.0) -> list:
    """Poll until the device's stored history is non-empty."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _history(loc, tracker, device)
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no position history for the device after {budget_s}s")
        time.sleep(1.0)


def _wait_gone(loc, tracker: str, budget_s: float = 60.0) -> None:
    """Poll DescribeTracker until it reports the tracker not found."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            loc.describe_tracker(TrackerName=tracker)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"tracker still described {budget_s}s after its delete")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a tracker makes its stored history unreadable and its position updates refused,
    while a live sibling tracker keeps serving the same device's history.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_GetDevicePositionHistory.html
    """
    loc = ctx.client("location")
    doomed = ctx.unique_name("sim2real-behav-location-trk-")
    control = ctx.unique_name("sim2real-behav-location-trk-")
    for name in (doomed, control):
        loc.create_tracker(TrackerName=name, Tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _teardown(lambda n=name: loc.delete_tracker(TrackerName=n), "ResourceNotFoundException")
        )

    device = ctx.unique_name("sim2real-dev-")
    sample = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    update = [{"DeviceId": device, "Position": _POSITION, "SampleTime": sample}]
    for name in (doomed, control):
        resp = loc.batch_update_device_position(TrackerName=name, Updates=update)
        assert resp["Errors"] == [], f"position update was refused: {resp['Errors']!r}"

    before = _wait_history(loc, doomed, device)
    assert [p["Position"] for p in before] == [_POSITION], f"stored history was {before!r}"

    loc.delete_tracker(TrackerName=doomed)
    _wait_gone(loc, doomed)

    got = _refusal(lambda: _history(loc, doomed, device))
    _assert_tracker_not_found(got, doomed, "history of the deleted tracker")
    got = _refusal(lambda: loc.batch_update_device_position(TrackerName=doomed, Updates=update))
    _assert_tracker_not_found(got, doomed, "a position update to the deleted tracker")

    kept = _wait_history(loc, control, device)
    assert [p["Position"] for p in kept] == [_POSITION], f"the live tracker's history was {kept!r}"
    assert kept[0]["DeviceId"] == device, f"the live tracker's history names {kept[0]['DeviceId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
