"""put-rum-events-id-not-matching-a-monitor-denied."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rum-events-id-not-matching-a-monitor-denied"
GROUP = "error-semantics"
SERVICES = ["rum"]

LOWER_UUID = "[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
DENIED = (403, "AccessDeniedException", "Caller principal does not have permissions for that resource.")


def _send(rum, monitor_id: str, event_id: str) -> None:
    rum.put_rum_events(
        Id=monitor_id,
        BatchId=str(uuid.uuid4()),
        AppMonitorDetails={"id": monitor_id, "version": "1.0.0"},
        UserDetails={"sessionId": str(uuid.uuid4()), "userId": str(uuid.uuid4())},
        RumEvents=[
            {
                "id": event_id,
                "timestamp": datetime.now(timezone.utc),
                "type": "com.amazon.rum.session_start_event",
                "metadata": json.dumps({"version": "1.0.0", "domain": "example.com"}),
                "details": json.dumps({"version": "1.0.0"}),
            }
        ],
    )


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the refusal fn raises; an accepted call raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"expected PutRumEvents to be refused, but it was accepted: {result!r}")


def _event_ids(rum, name: str, since_ms: int) -> set[str]:
    """Every event id GetAppMonitorData returns for the monitor since ``since_ms``."""
    ids: set[str] = set()
    # A NextToken is valid only for the TimeRange that minted it, so the range is fixed per read.
    time_range = {"After": since_ms, "Before": int(time.time() * 1000) + 60_000}
    token = None
    while True:
        kwargs = {
            "Name": name,
            "TimeRange": time_range,
            "MaxResults": 100,
        }
        if token:
            kwargs["NextToken"] = token
        page = rum.get_app_monitor_data(**kwargs)
        ids.update(json.loads(raw).get("event_id") for raw in page.get("Events", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRumEvents matches the app monitor Id exactly: the upper-case spelling of a live Id, and an Id
    breaking the UUID pattern, are refused with AccessDeniedException rather than a not-found or
    validation error, while the live Id keeps accepting events and only its own events are stored."""
    rum = ctx.client("rum")
    name = ctx.unique_name("sim2real-rum-idcase-")
    monitor_id = rum.create_app_monitor(
        Name=name, Domain="example.com", CwLogEnabled=False, Tags={"sim2real": CHECK}
    )["Id"]
    ctx.on_cleanup(lambda: rum.delete_app_monitor(Name=name))
    assert re.fullmatch(LOWER_UUID, monitor_id), "CreateAppMonitor returned an Id that is not a lower-case UUID"
    since_ms = int(time.time() * 1000) - 300_000

    upper_id = monitor_id.upper()
    assert upper_id != monitor_id, "the minted Id has no lower-case hex digit to change"
    off_pattern_id = "g" * 8 + monitor_id[8:]

    before_event = str(uuid.uuid4())
    _send(rum, monitor_id, before_event)

    upper_event = str(uuid.uuid4())
    got = _refusal(lambda: _send(rum, upper_id, upper_event))
    assert got == DENIED, f"the upper-case spelling of a live Id gave {got!r}, expected {DENIED!r}"

    off_pattern_event = str(uuid.uuid4())
    got = _refusal(lambda: _send(rum, off_pattern_id, off_pattern_event))
    assert got == DENIED, f"an Id breaking the UUID pattern gave {got!r}, expected {DENIED!r}"

    after_event = str(uuid.uuid4())
    _send(rum, monitor_id, after_event)

    listed = {
        summary["Id"]
        for page in rum.get_paginator("list_app_monitors").paginate()
        for summary in page.get("AppMonitorSummaries", [])
    }
    assert monitor_id in listed, "ListAppMonitors does not list the app monitor just created"
    assert upper_id not in listed and off_pattern_id not in listed, "a refused Id appears in ListAppMonitors"

    # Ingestion is asynchronous: wait until both accepted events are readable, then read once more.
    accepted = {before_event, after_event}
    deadline = time.monotonic() + min(240.0, max((ctx.time_left() or 300.0) - 60.0, 30.0))
    delay = 1.0
    seen = _event_ids(rum, name, since_ms)
    while not accepted <= seen:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(accepted - seen)} of 2 accepted events never became readable through GetAppMonitorData"
            )
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
        seen = _event_ids(rum, name, since_ms)

    seen = _event_ids(rum, name, since_ms)
    assert seen == accepted, (
        f"the monitor stores {len(seen)} events; expected exactly the 2 accepted ones "
        f"(refused upper-case: {upper_event in seen}, refused off-pattern: {off_pattern_event in seen})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
