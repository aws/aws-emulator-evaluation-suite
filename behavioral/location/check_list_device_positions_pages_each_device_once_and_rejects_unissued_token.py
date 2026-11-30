"""list-device-positions-pages-each-device-once-and-rejects-unissued-token."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-device-positions-pages-each-device-once-and-rejects-unissued-token"
GROUP = "tracking"
SERVICES = ["location"]

_PAGE = 2
_FLEET = 5
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"call was accepted, answering {answer.get('Entries')!r}")


def _all_listed(loc, tracker: str, want: set[str], budget_s: float) -> None:
    """Poll the unpaged listing until every device written is visible."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {e["DeviceId"] for e in loc.list_device_positions(TrackerName=tracker)["Entries"]}
        if want <= seen:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s the listing held {sorted(seen)!r}, "
                                 f"want {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Paging ListDevicePositions by NextToken yields every device exactly once, at most MaxResults
    per page, and ends on a page with no token; a token the service never issued is refused.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_ListDevicePositions.html
    """
    loc = ctx.client("location")
    tracker = ctx.unique_name("sim2real-lstpos-")
    loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t),
                             "ResourceNotFoundException"))

    stamp = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    devices = {f"unit-{i:02d}": [-120.0 + i * 0.5, 40.0 + i * 0.25] for i in range(_FLEET)}
    put = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": d, "SampleTime": stamp, "Position": p} for d, p in devices.items()])
    assert put["Errors"] == [], f"position updates were refused: {put['Errors']!r}"
    _all_listed(loc, tracker, set(devices), min(120.0, (ctx.time_left() or 360.0) / 3))

    pages: list[list[dict]] = []
    token = None
    while True:
        kwargs = {"TrackerName": tracker, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        page = loc.list_device_positions(**kwargs)
        pages.append(page["Entries"])
        assert len(page["Entries"]) <= _PAGE, (
            f"page {len(pages)} held {len(page['Entries'])} entries, MaxResults was {_PAGE}")
        token = page.get("NextToken")
        if not token:
            break
        assert len(pages) <= _FLEET + 1, f"paging did not end after {len(pages)} pages"

    listed = [e["DeviceId"] for p in pages for e in p]
    assert sorted(listed) == sorted(devices), (
        f"paged ids {sorted(listed)!r}, want each of {sorted(devices)!r} exactly once")
    assert len(pages) >= -(-_FLEET // _PAGE), (
        f"{_FLEET} devices at {_PAGE} per page came back in {len(pages)} pages")
    positions = {e["DeviceId"]: e["Position"] for p in pages for e in p}
    for dev, pos in devices.items():
        assert positions[dev] == pos, f"{dev} listed at {positions[dev]!r}, written at {pos!r}"

    got = _refusal(lambda: loc.list_device_positions(
        TrackerName=tracker, MaxResults=_PAGE, NextToken=_FORGED_TOKEN))
    assert got == ("ValidationException", "'NextToken' must be a valid token."), f"unissued token answered {got!r}"

    first = loc.list_device_positions(TrackerName=tracker, MaxResults=_PAGE)
    assert first.get("NextToken") and len(first["Entries"]) == _PAGE, (
        f"first page after the refusal held {len(first['Entries'])} entries, "
        f"token present {bool(first.get('NextToken'))}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
