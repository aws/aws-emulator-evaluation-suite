"""device-position-history-returns-just-written-samples-with-metadata."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-position-history-returns-just-written-samples-with-metadata"
GROUP = "tracking"
SERVICES = ["location"]

_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _history(loc, tracker: str, device: str) -> list:
    """Every stored sample of ``device``, following NextToken to the end."""
    out: list = []
    kwargs = {"TrackerName": tracker, "DeviceId": device}
    while True:
        page = loc.get_device_position_history(**kwargs)
        out.extend(page["DevicePositions"])
        token = page.get("NextToken")
        if not token:
            return out
        kwargs["NextToken"] = token


def _wait_for_count(loc, tracker: str, device: str, want: int, budget_s: float) -> list:
    deadline = time.monotonic() + budget_s
    while True:
        got = _history(loc, tracker, device)
        if len(got) >= want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"history held {len(got)} sample(s) after {budget_s}s, expected {want}: {got!r}"
            )
        time.sleep(2)


def _ms(ts: datetime.datetime) -> datetime.datetime:
    return ts.replace(microsecond=(ts.microsecond // 1000) * 1000)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Samples written with BatchUpdateDevicePosition appear in GetDevicePositionHistory with
    their position, sample time, accuracy and properties intact, and BatchGetDevicePosition
    reports the later sample as the device's current position.
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-loc-hist-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t), _NOT_FOUND))

    device = "sim2real-courier-7"
    now = datetime.datetime.now(datetime.timezone.utc)
    earlier = _ms(now - datetime.timedelta(minutes=20))
    later = _ms(now - datetime.timedelta(minutes=10))
    writes = [
        (earlier, [-122.3321, 47.6062], {"leg": "pickup"}, 12.0),
        (later, [-122.3493, 47.6205], {"leg": "dropoff"}, 4.5),
    ]
    for sample_time, position, props, accuracy in writes:
        resp = loc.batch_update_device_position(TrackerName=tracker, Updates=[{
            "DeviceId": device, "SampleTime": sample_time, "Position": position,
            "PositionProperties": props, "Accuracy": {"Horizontal": accuracy},
        }])
        assert resp["Errors"] == [], f"BatchUpdateDevicePosition reported errors: {resp['Errors']!r}"

    budget = min(60.0, ctx.time_left() or 60.0)
    stored = _wait_for_count(loc, tracker, device, len(writes), budget_s=budget)
    by_time = {p["SampleTime"]: p for p in stored}
    assert set(by_time) == {earlier, later}, (
        f"history sample times were {sorted(by_time)!r}, expected exactly {[earlier, later]!r}"
    )
    for sample_time, position, props, accuracy in writes:
        got = by_time[sample_time]
        assert got["DeviceId"] == device, f"sample at {sample_time} names device {got['DeviceId']!r}"
        assert got["Position"] == position, (
            f"sample at {sample_time} has position {got['Position']!r}, expected {position!r}"
        )
        assert got.get("PositionProperties") == props, (
            f"sample at {sample_time} has properties {got.get('PositionProperties')!r}, "
            f"expected {props!r}"
        )
        assert got.get("Accuracy") == {"Horizontal": accuracy}, (
            f"sample at {sample_time} has accuracy {got.get('Accuracy')!r}, expected {accuracy!r}"
        )

    current = loc.batch_get_device_position(TrackerName=tracker, DeviceIds=[device])
    assert current["Errors"] == [], f"BatchGetDevicePosition reported errors: {current['Errors']!r}"
    assert len(current["DevicePositions"]) == 1, (
        f"BatchGetDevicePosition returned {len(current['DevicePositions'])} positions, expected 1"
    )
    latest = current["DevicePositions"][0]
    assert (latest["SampleTime"], latest["Position"]) == (later, writes[1][1]), (
        f"current position is {latest['Position']!r} at {latest['SampleTime']!r}, "
        f"expected the later sample {writes[1][1]!r} at {later!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
