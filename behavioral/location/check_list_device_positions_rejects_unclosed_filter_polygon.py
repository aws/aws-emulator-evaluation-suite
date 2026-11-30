"""list-device-positions-rejects-unclosed-filter-polygon."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-device-positions-rejects-unclosed-filter-polygon"
GROUP = "tracking"
SERVICES = ["location"]

# A square around a point in Seattle; the first and last vertices coincide, closing the ring.
_RING = [[-122.40, 47.58], [-122.30, 47.58], [-122.30, 47.65], [-122.40, 47.65], [-122.40, 47.58]]
_INSIDE = [-122.35, 47.61]
_OUTSIDE = [-122.10, 47.80]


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


def _listed(loc, tracker: str, ring=None) -> set:
    """Every device id ListDevicePositions returns, following NextToken, optionally filtered."""
    kwargs = {"TrackerName": tracker}
    if ring is not None:
        kwargs["FilterGeometry"] = {"Polygon": [ring]}
    seen = set()
    while True:
        page = loc.list_device_positions(**kwargs)
        seen.update(e["DeviceId"] for e in page["Entries"])
        token = page.get("NextToken")
        if not token:
            return seen
        kwargs["NextToken"] = token


def _until(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``, waiting out ingestion of the stored positions."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {sorted(want)!r}, last read {sorted(got)!r}")
        time.sleep(1.0)


def _refusal(fn) -> tuple:
    """The (code, message) a refused call raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A closed polygon filter returns only the devices whose last position lies inside it,
    while the same ring left open is refused and the filtered listing is unchanged.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_ListDevicePositions.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-behav-location-trk-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker), "ResourceNotFoundException"))

    inside = ctx.unique_name("sim2real-in-")
    outside = ctx.unique_name("sim2real-out-")
    now = datetime.datetime.now(datetime.timezone.utc)
    resp = loc.batch_update_device_position(
        TrackerName=tracker,
        Updates=[
            {"DeviceId": inside, "Position": _INSIDE, "SampleTime": now},
            {"DeviceId": outside, "Position": _OUTSIDE, "SampleTime": now},
        ],
    )
    assert resp["Errors"] == [], f"position updates were refused: {resp['Errors']!r}"

    _until(lambda: _listed(loc, tracker), {inside, outside}, "unfiltered listing")
    _until(lambda: _listed(loc, tracker, _RING), {inside}, "listing filtered by the closed square")

    unclosed = _RING[:-1] + [[-122.40, 47.59]]
    code, message = _refusal(lambda: _listed(loc, tracker, unclosed))
    expected = (
        "'FilterGeometry.Polygon' contains an open ring. "
        "Close the ring by ensuring the first and last positions are equal."
    )
    assert (code, message) == ("ValidationException", expected), (
        f"an open filter ring gave {(code, message)!r}"
    )

    after = _listed(loc, tracker, _RING)
    assert after == {inside}, f"the closed filter after the refusal returned {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
