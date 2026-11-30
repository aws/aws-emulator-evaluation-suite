"""list-device-positions-rejects-unissued-next-token."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-device-positions-rejects-unissued-next-token"
GROUP = "tracking"
SERVICES = ["location"]

_NOT_FOUND = "ResourceNotFoundException"
_FORGED = "c2ltMnJlYWwtbm90LWEtcGFnZS10b2tlbg"
_EXPECTED_MESSAGE = "'NextToken' must be a valid token."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """ListDevicePositions follows a NextToken it issued to the remaining device, and refuses a
    token it never issued with a ValidationException instead of restarting the listing.
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-loc-ldp-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t), _NOT_FOUND))

    sample_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    devices = {"sim2real-van-a": [-122.33, 47.61], "sim2real-van-b": [-122.31, 47.62]}
    resp = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": d, "SampleTime": sample_time, "Position": p} for d, p in devices.items()
    ])
    assert resp["Errors"] == [], f"BatchUpdateDevicePosition reported errors: {resp['Errors']!r}"

    deadline = time.monotonic() + min(60.0, ctx.time_left() or 60.0)
    while True:
        first = loc.list_device_positions(TrackerName=tracker, MaxResults=1)
        if first.get("NextToken"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60s the first single-entry page still carried no NextToken: {first!r}"
            )
        time.sleep(2)
    issued = first["NextToken"]

    got = _refusal(lambda: loc.list_device_positions(
        TrackerName=tracker, MaxResults=1, NextToken=_FORGED))
    assert got == ("ValidationException", _EXPECTED_MESSAGE), (
        f"an unissued NextToken drew {got!r}, expected ValidationException with "
        f"{_EXPECTED_MESSAGE!r}"
    )

    second = loc.list_device_positions(TrackerName=tracker, MaxResults=1, NextToken=issued)
    seen = [e["DeviceId"] for e in first["Entries"] + second["Entries"]]
    assert sorted(seen) == sorted(devices), (
        f"the issued token's two pages listed {seen!r}, expected each of {sorted(devices)!r} once"
    )
    assert not second.get("NextToken"), (
        f"the last page of two devices carried a further NextToken: {second.get('NextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
