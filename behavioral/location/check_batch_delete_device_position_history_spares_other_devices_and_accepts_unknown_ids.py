"""batch-delete-device-position-history-spares-other-devices-and-accepts-unknown-ids."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-device-position-history-spares-other-devices-and-accepts-unknown-ids"
GROUP = "tracking"
SERVICES = ["location"]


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _history(loc, tracker: str, device: str) -> list:
    pages = loc.get_paginator("get_device_position_history").paginate(
        TrackerName=tracker, DeviceId=device
    )
    return [p for page in pages for p in page["DevicePositions"]]


def _poll_count(loc, tracker: str, device: str, want: int, budget_s: float) -> list:
    """Read a device's history until it holds ``want`` positions; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _history(loc, tracker, device)
        if len(seen) == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{device!r} history held {len(seen)} position(s) after {budget_s}s, expected {want}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting position history clears only the named devices, answers no error for an id the
    tracker never saw, and an id outside the id pattern refuses the whole batch, leaving the
    history of every device it names in place.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_BatchDeleteDevicePositionHistory.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-location-hist-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": "batch-delete-history"})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    sent = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": "bike-red", "Position": [-0.12, 51.50], "SampleTime": now},
        {"DeviceId": "bike-blue", "Position": [-0.13, 51.51], "SampleTime": now},
        {"DeviceId": "bike-green", "Position": [-0.14, 51.52], "SampleTime": now},
    ])
    assert sent["Errors"] == [], f"the position updates were refused: {sent['Errors']!r}"
    budget = min(90.0, max(10.0, (ctx.time_left() or 360.0) / 4))
    _poll_count(loc, tracker, "bike-red", 1, budget)
    _poll_count(loc, tracker, "bike-blue", 1, budget)
    _poll_count(loc, tracker, "bike-green", 1, budget)

    got = _error(lambda: loc.batch_delete_device_position_history(
        TrackerName=tracker, DeviceIds=["bike-green", "bike green"]))
    assert got == ("ValidationException", r"'DeviceIds[1]' must match regex ^[-._\p{L}\p{N}]+$"), (
        f"an id with a space was refused as {got!r}"
    )

    answer = loc.batch_delete_device_position_history(
        TrackerName=tracker, DeviceIds=["bike-red", "bike-never-reported"])
    assert answer["Errors"] == [], (
        f"a delete naming a known and a never-reported device answered errors {answer['Errors']!r}"
    )
    # The refused batch was sent before this delete, so once 'bike-red' reads empty any delete
    # wrongly applied for 'bike-green' has had at least as long to become visible.
    _poll_count(loc, tracker, "bike-red", 0, budget)
    blue = _history(loc, tracker, "bike-blue")
    assert len(blue) == 1 and blue[0]["Position"] == [-0.13, 51.51], (
        f"the unnamed device's history read {blue!r}, expected its one position untouched"
    )
    green = _history(loc, tracker, "bike-green")
    assert len(green) == 1 and green[0]["Position"] == [-0.14, 51.52], (
        f"the device named in the refused batch read {green!r}, expected its one position untouched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
