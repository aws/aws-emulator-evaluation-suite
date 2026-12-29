"""put-rum-events-old-id-after-name-reuse-denied."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rum-events-old-id-after-name-reuse-denied"
GROUP = "data-plane"
SERVICES = ["rum"]

UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
REFUSAL = (403, "AccessDeniedException", "Caller principal does not have permissions for that resource.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _batch(monitor_id: str, monitor_name: str) -> dict:
    """One page-view event addressed to ``monitor_id`` in the path and the body."""
    return {
        "Id": monitor_id,
        "BatchId": str(uuid.uuid4()),
        "AppMonitorDetails": {"id": monitor_id, "name": monitor_name, "version": "1.0.0"},
        "UserDetails": {"sessionId": str(uuid.uuid4()), "userId": str(uuid.uuid4())},
        "RumEvents": [
            {
                "id": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc),
                "type": "com.amazon.rum.page_view_event",
                "metadata": json.dumps({"version": "1.0.0", "domain": "example.com"}),
                "details": json.dumps({"version": "1.0.0", "pageId": "/reuse"}),
            }
        ],
    }


def _refusal(fn):
    """(HTTP status, code, message) of the error ``fn`` raises; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"expected the call to be refused, but it was accepted: {result!r}")


def _until_refused(fn, budget_s: float):
    """Repeat ``fn`` until it is refused and return that refusal; ingestion may honour a
    deleted Id for a while. Raises when it is still accepted after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    accepted = 0
    while True:
        try:
            fn()
        except ClientError as exc:
            return (
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"],
                exc.response["Error"].get("Message"),
            )
        accepted += 1
        if time.monotonic() >= deadline:
            raise AssertionError(f"still accepted after {budget_s:.0f}s ({accepted} accepted calls)")
        time.sleep(2.0)


def _until_gone(rum, name: str, budget_s: float):
    """GetAppMonitor's refusal for ``name`` once its delete has taken effect."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rum.get_app_monitor(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"app monitor {name} still readable {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _ids_listed_under(rum, name: str, want: str, budget_s: float) -> list:
    """The Ids ListAppMonitors shows under ``name``, read until they are ``[want]`` or the
    budget runs out; a list may trail a delete and a create."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = [
            s["Id"]
            for page in rum.get_paginator("list_app_monitors").paginate()
            for s in page["AppMonitorSummaries"]
            if s["Name"] == name
        ]
        if ids == [want] or time.monotonic() >= deadline:
            return ids
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An app monitor's PutRumEvents identity is its Id, not its name: once the name is deleted
    and created again, the new Id accepts events while the old Id is refused with
    AccessDeniedException, and the name resolves only to the new Id."""
    rum = ctx.client("rum")
    name = ctx.unique_name("sim2real-rum-reuse-")
    left = ctx.time_left()
    left = 300.0 if left is None else left

    first_id = rum.create_app_monitor(
        Name=name, Domain="example.com", CwLogEnabled=False, Tags={"sim2real": "rum-name-reuse"}
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: rum.delete_app_monitor(Name=name), "ResourceNotFoundException"))
    assert re.fullmatch(UUID_RE, first_id), f"CreateAppMonitor returned an Id of shape {len(first_id)} chars"

    rum.put_rum_events(**_batch(first_id, name))

    rum.delete_app_monitor(Name=name)
    gone = _until_gone(rum, name, min(90.0, left / 4))
    assert gone == ("ResourceNotFoundException", f"Resource not found {name}"), f"read after delete gave {gone!r}"

    second_id = rum.create_app_monitor(
        Name=name, Domain="example.com", CwLogEnabled=False, Tags={"sim2real": "rum-name-reuse"}
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: rum.delete_app_monitor(Name=name), "ResourceNotFoundException"))
    assert re.fullmatch(UUID_RE, second_id), f"the second CreateAppMonitor returned an Id of {len(second_id)} chars"
    assert second_id != first_id, "creating the name again returned the deleted monitor's Id"

    got = _until_refused(lambda: rum.put_rum_events(**_batch(first_id, name)), min(240.0, left / 2))
    assert got == REFUSAL, f"PutRumEvents to the deleted Id gave {got!r}, expected {REFUSAL!r}"

    rum.put_rum_events(**_batch(second_id, name))

    read = rum.get_app_monitor(Name=name)["AppMonitor"]
    assert read["Id"] == second_id, "GetAppMonitor resolves the reused name to an Id other than the new one"
    listed = _ids_listed_under(rum, name, second_id, min(90.0, left / 4))
    assert listed == [second_id], f"ListAppMonitors lists {len(listed)} monitor(s) under the name, expected the new one alone"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
