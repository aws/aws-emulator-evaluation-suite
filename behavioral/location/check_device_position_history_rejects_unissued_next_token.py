"""device-position-history-rejects-unissued-next-token."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-position-history-rejects-unissued-next-token"
GROUP = "tracking"
SERVICES = ["location"]

_DEVICE = "courier-7"
_FORGED_TOKEN = "ZGV2aWNlLWhpc3RvcnktZm9yZ2VkLXRva2Vu"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _history(loc, tracker: str) -> list[list[float]]:
    positions: list[list[float]] = []
    kwargs = {"TrackerName": tracker, "DeviceId": _DEVICE}
    for _ in range(20):
        resp = loc.get_device_position_history(**kwargs)
        positions.extend(p["Position"] for p in resp["DevicePositions"])
        if not resp.get("NextToken"):
            return positions
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError(f"GetDevicePositionHistory kept paging; positions so far {positions!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetDevicePositionHistory refuses a NextToken it never issued with ValidationException, while
    the token it issued resumes the history, and the stored history is unchanged.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_GetDevicePositionHistory.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-trktok-")
    # AccuracyBased with no accuracy given stores every update that moves the device at all.
    loc.create_tracker(
        TrackerName=tracker,
        PositionFiltering="AccuracyBased",
        Description="sim2real history token refusal",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: loc.delete_tracker(TrackerName=tracker), "ResourceNotFoundException")
    )

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    written = [[-122.33, 47.61], [-122.20, 47.70]]
    for n, position in enumerate(written):
        upd = loc.batch_update_device_position(
            TrackerName=tracker,
            Updates=[
                {
                    "DeviceId": _DEVICE,
                    "SampleTime": start + datetime.timedelta(minutes=2 * n),
                    "Position": position,
                }
            ],
        )
        assert upd["Errors"] == [], f"BatchUpdateDevicePosition reported {upd['Errors']!r}"

    deadline = time.monotonic() + 90
    while (stored := _history(loc, tracker)) != written:
        assert time.monotonic() < deadline, f"history never reached {written!r}; saw {stored!r}"
        time.sleep(2)

    # Positive control: the issued token leads to the second sample.
    first = loc.get_device_position_history(TrackerName=tracker, DeviceId=_DEVICE, MaxResults=1)
    issued = first.get("NextToken")
    assert issued, f"a one-sample page of a two-sample history carried no NextToken: {first!r}"
    rest = loc.get_device_position_history(
        TrackerName=tracker, DeviceId=_DEVICE, MaxResults=1, NextToken=issued
    )
    resumed = [p["Position"] for p in first["DevicePositions"] + rest["DevicePositions"]]
    assert resumed == written, f"the issued token resumed to {resumed!r}, expected {written!r}"

    code, message = _refusal(
        lambda: loc.get_device_position_history(
            TrackerName=tracker, DeviceId=_DEVICE, MaxResults=1, NextToken=_FORGED_TOKEN
        )
    )
    assert code == "ValidationException", f"a forged NextToken was refused with {code!r}: {message!r}"
    assert message == "'NextToken' must be a valid token.", (
        f"forged NextToken refusal message was {message!r}"
    )

    assert _history(loc, tracker) == written, "the stored history changed across the refused call"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
