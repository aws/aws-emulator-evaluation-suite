"""batch-delete-memory-records-removes-each-named-record."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-memory-records-removes-each-named-record"
GROUP = "memory-records"
SERVICES = ["bedrock-agentcore"]

_SCOPE = "/library/shelves/"
# MemoryRecordId is ^mem-[a-zA-Z0-9-_]*$ with 40 to 50 characters in all.
_RECORD_ID = re.compile(r"mem-[A-Za-z0-9_-]{36,46}")


def _wait_s(ctx, cap: float, keep: float) -> float:
    """Seconds to spend waiting: ``cap``, cut to leave ``keep`` of the run's time, never under 20."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(20.0, min(cap, left - keep))


def _until(ctx, read, done, what: str, cap: float, keep: float = 60.0):
    """Re-read until ``done(value)``; raise naming the last value when the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap, keep)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(2)


def _remove_memory(control, memory_id: str) -> None:
    """Delete the memory once it is past CREATING; it holds no key or role, so DELETING is enough."""
    deadline = time.monotonic() + 40
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETING":
            return
        if status != "CREATING":
            control.delete_memory(memoryId=memory_id)
            return
        if time.monotonic() >= deadline:
            raise AssertionError("memory still CREATING at the end of its teardown, so it was not deleted")
        time.sleep(2)


def _memory(ctx, control) -> str:
    name = ctx.unique_name("sim2real_shelf").replace("-", "_")[:48]
    out = control.create_memory(name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})["memory"]
    memory_id = out["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert out["arn"] == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:memory/{memory_id}", (
        f"memory arn {out['arn']!r} does not name this region, account and memory id"
    )
    status = _until(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                    lambda s: s != "CREATING", "memory never left CREATING", 600, 180)
    assert status == "ACTIVE", f"memory settled as {status!r}, expected 'ACTIVE'"
    return memory_id


def _store(data, memory_id: str, books: dict) -> dict:
    """Store one record per entry; a memory that just turned ACTIVE may refuse writes briefly."""
    entries = [{"requestIdentifier": key, "namespaces": [_SCOPE], "content": {"text": text},
                "timestamp": dt.datetime.now(dt.timezone.utc)} for key, text in books.items()]
    for attempt in range(8):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=entries)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)
    assert out["failedRecords"] == [], f"record creation refused {out['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in out["successfulRecords"]}
    assert set(ids) == set(books), f"created requestIdentifiers {sorted(ids)!r}, expected {sorted(books)!r}"
    bad = [i for i in ids.values() if not _RECORD_ID.fullmatch(i)]
    assert not bad, f"memoryRecordId values outside the MemoryRecordId pattern: {bad!r}"
    return ids


def _shelf(data, memory_id: str) -> dict:
    listed, token = {}, None
    while True:
        args = {"memoryId": memory_id, "namespace": _SCOPE, "maxResults": 20}
        if token:
            args["nextToken"] = token
        page = data.list_memory_records(**args)
        listed.update({s["memoryRecordId"]: s["content"]["text"] for s in page["memoryRecordSummaries"]})
        token = page.get("nextToken")
        if not token:
            return listed


def _read_error(fn):
    """(code, message) of the refusal ``fn`` meets; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the read should be refused, it returned {got!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDeleteMemoryRecords reports every named record SUCCEEDED with none failed; those
    records then read as not found and leave the listing, and the record left out stays.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _memory(ctx, control)

    books = {"atlas": "Shelf A holds the atlas.", "novel": "Shelf B holds a novel.",
             "poems": "Shelf C holds poems."}
    ids = _store(data, memory_id, books)
    every = {ids[k]: text for k, text in books.items()}
    _until(ctx, lambda: _shelf(data, memory_id), lambda got: got == every,
           "the namespace never listed the three stored records", 120)

    named = ["atlas", "novel"]
    answer = data.batch_delete_memory_records(
        memoryId=memory_id, records=[{"memoryRecordId": ids[k]} for k in named],
    )
    assert answer["failedRecords"] == [], f"failedRecords should be empty, got {answer['failedRecords']!r}"
    reported = sorted((r["memoryRecordId"], r["status"]) for r in answer["successfulRecords"])
    expected = sorted((ids[k], "SUCCEEDED") for k in named)
    assert reported == expected, f"successfulRecords (id, status) {reported!r}, expected {expected!r}"

    left = {ids["poems"]: books["poems"]}
    listed = _until(ctx, lambda: _shelf(data, memory_id), lambda got: got == left,
                    "the namespace listing still held deleted records", 120)
    assert listed == left, f"namespace listing {listed!r}, expected only the record left out"
    for key in named:
        got = _read_error(lambda k=key: data.get_memory_record(memoryId=memory_id, memoryRecordId=ids[k]))
        assert got == ("ResourceNotFoundException", "The memory record was not found"), (
            f"GetMemoryRecord on the deleted {key} record answered {got!r}"
        )
    kept = data.get_memory_record(memoryId=memory_id, memoryRecordId=ids["poems"])["memoryRecord"]
    assert (kept["memoryRecordId"], kept["content"]["text"]) == (ids["poems"], books["poems"]), (
        f"the record left out reads as {(kept['memoryRecordId'], kept['content']['text'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
