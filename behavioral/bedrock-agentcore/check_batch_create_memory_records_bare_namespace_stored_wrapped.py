"""batch-create-memory-records-bare-namespace-stored-wrapped."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-bare-namespace-stored-wrapped"
GROUP = "representation"
SERVICES = ["bedrock-agentcore"]

_BARE = "kitchen/recipes"
_WRAPPED = "/kitchen/recipes/"
_TEXT = "Guest is allergic to peanuts and sesame."


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _poll(ctx, read, done, *, what: str, limit_s: float):
    """Re-read until ``done(value)``; raise with the last value once the budget is spent."""
    stop = time.monotonic() + _budget_s(ctx, limit_s)
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} did not happen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _discard_memory(control, memory_id: str) -> None:
    """DeleteMemory once the memory has settled, then wait for GetMemory to report it gone."""
    stop = time.monotonic() + 600.0
    pause = 2.0
    requested = False
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and state not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            requested = True
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"memory {memory_id} was not gone 600s into teardown")


def _fetch(data, memory_id: str, record_id: str):
    """The stored record, or the refusal code GetMemoryRecord answers with."""
    try:
        return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _ids_under(data, memory_id: str, namespace: str) -> set[str]:
    """Every record id ListMemoryRecords returns for ``namespace``, across all pages."""
    found: set[str] = set()
    token = None
    while True:
        args = {"memoryId": memory_id, "namespace": namespace, "maxResults": 50}
        if token:
            args["nextToken"] = token
        page = data.list_memory_records(**args)
        found.update(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A record written with a namespace lacking its leading and trailing '/' is stored under the
    wrapped form, and ListMemoryRecords finds it by that wrapped namespace.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = ctx.unique_name("sim2real-nsform-").replace("-", "_")[:48]
    made = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK},
        description="sim2real stored namespace form",
    )["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda mid=memory_id: _discard_memory(control, mid))

    state = _poll(
        ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s != "CREATING", what="memory leaving CREATING", limit_s=600.0,
    )
    assert state == "ACTIVE", f"memory settled in {state!r}, expected ACTIVE"

    rows = [{
        "requestIdentifier": "allergy-note",
        "namespaces": [_BARE],
        "content": {"text": _TEXT},
        "timestamp": _dt.datetime.now(_dt.timezone.utc),
    }]
    out = None
    stop = time.monotonic() + _budget_s(ctx, 120.0)
    for _ in range(10):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=rows)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or time.monotonic() > stop:
                raise
            time.sleep(2.0)
    assert out is not None, "the memory never accepted the record"
    assert out["failedRecords"] == [], f"the bare-namespace write failed: {out['failedRecords']!r}"
    made_ids = [(r["requestIdentifier"], r["status"]) for r in out["successfulRecords"]]
    assert made_ids == [("allergy-note", "SUCCEEDED")], f"write reported {out['successfulRecords']!r}"
    record_id = out["successfulRecords"][0]["memoryRecordId"]

    stored = _poll(ctx, lambda: _fetch(data, memory_id, record_id),
                   lambda r: isinstance(r, dict), what="the record becoming readable", limit_s=90.0)
    assert stored["namespaces"] == [_WRAPPED], (
        f"the record written under {_BARE!r} is stored with namespaces {stored['namespaces']!r}"
    )
    assert stored["content"]["text"] == _TEXT, f"stored content was {stored['content']!r}"

    listed = _poll(ctx, lambda: _ids_under(data, memory_id, _WRAPPED),
                   lambda ids: record_id in ids, what="the record listing under the wrapped namespace",
                   limit_s=90.0)
    assert listed == {record_id}, f"ListMemoryRecords under {_WRAPPED!r} returned {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
