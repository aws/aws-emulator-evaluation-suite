"""batch-delete-position-history-ignores-unknown-device."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-position-history-ignores-unknown-device"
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


def _listed(loc, tracker: str) -> set[str]:
    ids: set[str] = set()
    for page in loc.get_paginator("list_device_positions").paginate(TrackerName=tracker):
        ids.update(entry["DeviceId"] for entry in page["Entries"])
    return ids


def _until_listed(loc, tracker: str, want: set[str], budget_s: float = 60.0) -> set[str]:
    """The tracker's listed devices, polled until they equal ``want`` or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _listed(loc, tracker)
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting position history for a batch that also names a device the tracker never saw
    reports no error for it, erases the named known device and spares the unnamed one.

    Reference: https://docs.aws.amazon.com/location/previous/APIReference/API_BatchDeleteDevicePositionHistory.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-trk-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))

    when = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    bike, scooter, ghost = "bike-3", "scooter-9", "never-reported"
    answer = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": bike, "SampleTime": when, "Position": [2.35, 48.85]},
        {"DeviceId": scooter, "SampleTime": when, "Position": [2.29, 48.86]},
    ])
    assert answer["Errors"] == [], f"storing the positions was refused: {answer['Errors']!r}"
    before = _until_listed(loc, tracker, {bike, scooter})
    assert before == {bike, scooter}, f"the tracker listed {sorted(before)!r} before the delete"

    erased = loc.batch_delete_device_position_history(TrackerName=tracker,
                                                       DeviceIds=[bike, ghost])
    assert erased["Errors"] == [], (
        f"a device the tracker never saw was reported as an error: {erased['Errors']!r}"
    )

    after = _until_listed(loc, tracker, {scooter})
    assert after == {scooter}, f"after the delete the tracker lists {sorted(after)!r}"
    try:
        found = loc.get_device_position(TrackerName=tracker, DeviceId=bike)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the erased device still reads at {found['Position']!r}")
    assert got == ("ResourceNotFoundException", "records not found for given deviceId"), (
        f"reading the erased device answered {got!r}"
    )
    spared = loc.get_device_position(TrackerName=tracker, DeviceId=scooter)
    assert spared["Position"] == [2.29, 48.86], (
        f"the unnamed device now reads at {spared['Position']!r}, expected [2.29, 48.86]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
