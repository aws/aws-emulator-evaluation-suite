"""update-tracker-to-distance-filtering-drops-later-short-move."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-tracker-to-distance-filtering-drops-later-short-move"
GROUP = "tracking"
SERVICES = ["location"]

_UNIT = "van-31"
_ORIGIN = [-122.3321, 47.6062]
_STEP = [-122.33206, 47.6062]      # about 3 m east of the origin
_SHUFFLE = [-122.33202, 47.6062]   # about 3 m east of the step
_ACROSS = [-122.2500, 47.6500]     # several kilometres away


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trail(loc, tracker: str) -> list[list[float]]:
    """The unit's stored positions, every page, ordered by sample time."""
    rows: list[dict] = []
    kwargs = {"TrackerName": tracker, "DeviceId": _UNIT}
    while True:
        page = loc.get_device_position_history(**kwargs)
        rows.extend(page["DevicePositions"])
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    return [r["Position"] for r in sorted(rows, key=lambda r: r["SampleTime"])]


def _await_trail(loc, tracker: str, last, budget_s: float) -> list[list[float]]:
    """Poll the history until its latest stored position is ``last``."""
    deadline = time.monotonic() + budget_s
    while True:
        trail = _trail(loc, tracker)
        if trail and trail[-1] == last:
            return trail
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f}s the history ended {trail[-1:]!r}, "
                                 f"expected {last!r}")
        time.sleep(2)


def _settled_trail(loc, tracker: str, budget_s: float, reads: int = 3) -> list[list[float]]:
    """Re-read the history until ``reads`` consecutive reads agree, so a late sample shows."""
    deadline = time.monotonic() + budget_s
    seen = [_trail(loc, tracker)]
    while len(seen) < reads or any(t != seen[-1] for t in seen[-reads:]):
        assert time.monotonic() < deadline, f"the history kept changing: {seen[-reads:]!r}"
        time.sleep(2)
        seen.append(_trail(loc, tracker))
    return seen[-1]


def _send(loc, tracker: str, when, position) -> None:
    answer = loc.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{"DeviceId": _UNIT, "SampleTime": when, "Position": position}])
    assert answer["Errors"] == [], f"the position update was refused: {answer['Errors']!r}"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "plane:control",
      "dp:api")
def run(ctx) -> None:
    """A tracker that stores a 3 m move under AccuracyBased filtering drops the next 3 m move
    once UpdateTracker switches it to DistanceBased, and still stores a move of kilometres.

    Reference: https://docs.aws.amazon.com/location/previous/developerguide/start-tracking.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-loc-trkswitch-")
    loc.create_tracker(TrackerName=tracker, PositionFiltering="AccuracyBased",
                       Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t),
                             "ResourceNotFoundException"))
    budget = min(90.0, ctx.time_left() or 90.0)
    base = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=20)

    _send(loc, tracker, base, _ORIGIN)
    _await_trail(loc, tracker, _ORIGIN, budget)
    _send(loc, tracker, base + datetime.timedelta(minutes=2), _STEP)
    before = _await_trail(loc, tracker, _STEP, budget)
    assert before == [_ORIGIN, _STEP], f"AccuracyBased stored {before!r}, expected both samples"

    loc.update_tracker(TrackerName=tracker, PositionFiltering="DistanceBased")
    deadline = time.monotonic() + budget
    while (mode := loc.describe_tracker(TrackerName=tracker)["PositionFiltering"]) != "DistanceBased":
        assert time.monotonic() < deadline, f"DescribeTracker still read filtering {mode!r}"
        time.sleep(2)

    _send(loc, tracker, base + datetime.timedelta(minutes=4), _SHUFFLE)
    _send(loc, tracker, base + datetime.timedelta(minutes=6), _ACROSS)
    _await_trail(loc, tracker, _ACROSS, budget)
    after = _settled_trail(loc, tracker, budget)
    assert after == [_ORIGIN, _STEP, _ACROSS], (
        f"after the switch the history held {after!r}; the 3 m move should have been dropped"
    )
    latest = loc.get_device_position(TrackerName=tracker, DeviceId=_UNIT)["Position"]
    assert latest == _ACROSS, f"GetDevicePosition reported {latest!r}, expected {_ACROSS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
