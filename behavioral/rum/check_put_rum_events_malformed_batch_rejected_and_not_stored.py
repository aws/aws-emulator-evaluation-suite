"""put-rum-events-malformed-batch-rejected-and-not-stored."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rum-events-malformed-batch-rejected-and-not-stored"
GROUP = "error-semantics"
SERVICES = ["rum"]

UUID_PATTERN = "[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}"
SIZE_MESSAGE = "Invalid RumEvents size. Valid size is in range [1, 100]"


def _event(event_id: str) -> dict:
    return {
        "id": event_id,
        "timestamp": datetime.now(timezone.utc),
        "type": "com.amazon.rum.session_start_event",
        "metadata": json.dumps({"version": "1.0.0", "domain": "example.com"}),
        "details": json.dumps({"version": "1.0.0"}),
    }


def _request(monitor_id: str, event_ids: list[str], **override) -> dict:
    request = {
        "Id": monitor_id,
        "BatchId": str(uuid.uuid4()),
        "AppMonitorDetails": {"id": monitor_id, "version": "1.0.0"},
        "UserDetails": {"sessionId": str(uuid.uuid4()), "userId": str(uuid.uuid4())},
        "RumEvents": [_event(e) for e in event_ids],
    }
    request.update(override)
    return request


def _pattern_message(value: str, path: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at '{path}' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: " + UUID_PATTERN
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


def _stored_event_ids(rum, name: str, since_ms: int) -> set[str]:
    """Every event id GetAppMonitorData returns for the monitor since ``since_ms``."""
    seen: set[str] = set()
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
        seen.update(json.loads(raw).get("event_id") for raw in page.get("Events", []))
        token = page.get("NextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRumEvents refuses a batch of 0 or 101 events, a non-UUID BatchId or userId and a 256-character
    Alias with ValidationException naming the bad member, accepts and stores their legal neighbours
    (100 events, a 255-character Alias), and stores none of the refused events."""
    rum = ctx.client("rum")
    name = ctx.unique_name("sim2real-rum-badbatch-")
    monitor_id = rum.create_app_monitor(
        Name=name, Domain="example.com", CwLogEnabled=False, Tags={"sim2real": CHECK}
    )["Id"]
    ctx.on_cleanup(lambda: rum.delete_app_monitor(Name=name))
    assert re.fullmatch(UUID_PATTERN, monitor_id), "CreateAppMonitor returned an Id that is not a UUID"
    since_ms = int(time.time() * 1000) - 300_000

    refused_ids: set[str] = set()

    got = _refusal(lambda: rum.put_rum_events(**_request(monitor_id, [])))
    assert got == (400, "ValidationException", SIZE_MESSAGE), f"an empty RumEvents list gave {got!r}"

    oversized = [str(uuid.uuid4()) for _ in range(101)]
    refused_ids.update(oversized)
    got = _refusal(lambda: rum.put_rum_events(**_request(monitor_id, oversized)))
    assert got == (400, "ValidationException", SIZE_MESSAGE), f"a 101-event batch gave {got!r}"

    bad_batch = "z" * 36
    batch_event = str(uuid.uuid4())
    refused_ids.add(batch_event)
    got = _refusal(lambda: rum.put_rum_events(**_request(monitor_id, [batch_event], BatchId=bad_batch)))
    expected = (400, "ValidationException", _pattern_message(bad_batch, "batchId"))
    assert got == expected, f"a non-UUID BatchId gave {got!r}, expected {expected!r}"

    bad_user = "u" * 36
    user_event = str(uuid.uuid4())
    refused_ids.add(user_event)
    user_details = {"sessionId": str(uuid.uuid4()), "userId": bad_user}
    got = _refusal(
        lambda: rum.put_rum_events(**_request(monitor_id, [user_event], UserDetails=user_details))
    )
    expected = (400, "ValidationException", _pattern_message(bad_user, "userDetails.userId"))
    assert got == expected, f"a non-UUID userId gave {got!r}, expected {expected!r}"

    long_alias = "a" * 256
    alias_event = str(uuid.uuid4())
    refused_ids.add(alias_event)
    got = _refusal(lambda: rum.put_rum_events(**_request(monitor_id, [alias_event], Alias=long_alias)))
    expected = (
        400,
        "ValidationException",
        f"1 validation error detected: Value '{long_alias}' at 'alias' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    )
    assert got == expected, f"a 256-character Alias gave {got!r}, expected {expected!r}"

    # Legal neighbours of the refused inputs, sent after them: one event, and a 255-character Alias.
    control_event = str(uuid.uuid4())
    rum.put_rum_events(**_request(monitor_id, [control_event]))
    alias_ok_event = str(uuid.uuid4())
    rum.put_rum_events(**_request(monitor_id, [alias_ok_event], Alias="a" * 255))
    accepted_ids = {control_event, alias_ok_event}

    seen = _wait_readable(ctx, rum, name, since_ms, lambda ids: accepted_ids <= ids)
    assert seen == accepted_ids, (
        f"the monitor stores {len(seen)} events, {len(refused_ids & seen)} of them from refused "
        f"batches; expected exactly the {len(accepted_ids)} accepted ones"
    )

    # The upper size bound itself: a batch of exactly 100 events is accepted and all 100 are stored.
    # A read returns at most 100 events, so it covers only the window that starts with this batch.
    batch_since_ms = int(time.time() * 1000)
    full_batch = {str(uuid.uuid4()) for _ in range(100)}
    rum.put_rum_events(**_request(monitor_id, sorted(full_batch)))
    seen = _wait_readable(ctx, rum, name, batch_since_ms, lambda ids: full_batch <= ids)
    assert seen == full_batch, (
        f"the window holding the 100-event batch returns {len(seen)} events, "
        f"{len(full_batch & seen)} of them from the batch"
    )


def _wait_readable(ctx, rum, name: str, since_ms: int, ready) -> set[str]:
    """Poll GetAppMonitorData until ``ready(event_ids)`` holds; ingestion is asynchronous."""
    deadline = time.monotonic() + min(240.0, max((ctx.time_left() or 300.0) - 60.0, 30.0))
    delay = 1.0
    while True:
        seen = _stored_event_ids(rum, name, since_ms)
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"accepted events never became readable; {len(seen)} events stored")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
