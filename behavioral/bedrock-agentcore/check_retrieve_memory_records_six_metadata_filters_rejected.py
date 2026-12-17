"""retrieve-memory-records-six-metadata-filters-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-memory-records-six-metadata-filters-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_SPACE = "/clinic/visits/"
_QUERY = "Which patient reported a sore knee after running?"
_NOTE = "Patient reported a sore left knee after a long run and was advised to rest for a week."
# Five pre-filter values both notes share except "ward"; a sixth key exists only to exceed the limit.
_BASE = {"ward": "east", "shift": "night", "unit": "ortho", "kind": "visit", "source": "desk"}
_EXTRA = "region"


def _wait(ctx, probe, accept, *, label, cap_s):
    """Call ``probe`` until ``accept`` holds, bounded by the check budget; raise on timeout."""
    remaining = ctx.time_left()
    cap = cap_s if remaining is None else min(cap_s, max(remaining - 90.0, 5.0))
    stop = time.monotonic() + cap
    gap = 1.0
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} did not happen within {cap:.0f}s; last saw {seen!r}")
        time.sleep(gap)
        gap = min(gap * 2, 2.0)


def _error(fn):
    """The (code, message) a refused call carries; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


def _clause(key, value):
    return {"left": {"metadataKey": key}, "operator": "EQUALS_TO",
            "right": {"metadataValue": {"stringValue": value}}}


def _hits(data, memory_id, clauses):
    """Record ids a pre-filtered semantic search returns in one page."""
    answer = data.retrieve_memory_records(
        memoryId=memory_id, namespace=_SPACE,
        searchCriteria={"searchQuery": _QUERY, "topK": 10, "metadataFilters": clauses},
    )
    return {s["memoryRecordId"] for s in answer["memoryRecordSummaries"]}


def _retire(control, memory_id):
    """DeleteMemory once the memory is settled, then poll until GetMemory says not found."""
    stop = time.monotonic() + 600.0
    sent = False
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and state not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        time.sleep(2.0)
    raise AssertionError(f"memory {memory_id} was not gone 600s after teardown began")


def _erase(data, memory_id, record_id):
    try:
        data.delete_memory_record(memoryId=memory_id, memoryRecordId=record_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RetrieveMemoryRecords pre-filters a semantic search by five metadata filters, so an identical
    note with one other value is not returned, and refuses six filters with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    raw = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    indexed = [{"key": k, "type": "STRING"} for k in (*_BASE, _EXTRA)]
    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_rtfilt_").replace("-", "_")[:48],
        eventExpiryDuration=3, indexedKeys=indexed, tags={"sim2real": CHECK},
        description="sim2real retrieve metadata filter count",
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _retire(control, mid))

    settled = _wait(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                    lambda s: s != "CREATING", label="memory becoming usable", cap_s=600.0)
    assert settled == "ACTIVE", f"memory status settled at {settled!r}, expected ACTIVE"

    stamp = datetime.now(timezone.utc)
    kept = {k: {"stringValue": v} for k, v in _BASE.items()}
    kept[_EXTRA] = {"stringValue": "coast"}
    other = dict(kept, ward={"stringValue": "west"})
    notes = [
        {"requestIdentifier": "east-note", "namespaces": [_SPACE], "content": {"text": _NOTE},
         "timestamp": stamp, "metadata": kept},
        {"requestIdentifier": "west-note", "namespaces": [_SPACE], "content": {"text": _NOTE},
         "timestamp": stamp, "metadata": other},
    ]
    outcome = None
    for _ in range(10):
        try:
            outcome = data.batch_create_memory_records(memoryId=memory_id, records=notes)
            break
        except ClientError as exc:
            # A memory that has only just turned ACTIVE may still refuse writes briefly.
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            time.sleep(2.0)
    assert outcome is not None, "BatchCreateMemoryRecords was never accepted by the memory"
    assert outcome["failedRecords"] == [], f"some notes failed: {outcome['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in outcome["successfulRecords"]}
    assert sorted(ids) == ["east-note", "west-note"], f"unexpected write result {outcome!r}"
    for record_id in ids.values():
        ctx.on_cleanup(lambda r=record_id: _erase(data, memory_id, r))

    loose = [_clause(k, _BASE[k]) for k in ("shift", "unit", "kind", "source")]
    seen = _wait(ctx, lambda: _hits(data, memory_id, loose),
                 lambda found: set(ids.values()) <= found,
                 label="both notes becoming searchable under four filters", cap_s=180.0)
    assert seen == set(ids.values()), f"four filters found {len(seen)} notes, expected 2"

    tight = [*loose, _clause("ward", "east")]
    only = _hits(data, memory_id, tight)
    assert only == {ids["east-note"]}, (
        f"five filters found {len(only)} note(s); expected only the east one"
        f" (west present: {ids['west-note'] in only})"
    )

    refused = _error(lambda: raw.retrieve_memory_records(
        memoryId=memory_id, namespace=_SPACE,
        searchCriteria={"searchQuery": _QUERY, "topK": 10,
                        "metadataFilters": [*tight, _clause(_EXTRA, "coast")]},
    ))
    assert refused == ("ValidationException", (
        "1 validation error detected: Value at 'searchCriteria.metadataFilters' failed to satisfy "
        "constraint: Member must have length less than or equal to 5"
    )), f"a six-filter search was answered with {refused!r}"

    after = _hits(data, memory_id, tight)
    assert after == {ids["east-note"]}, f"after the refusal five filters found {len(after)} notes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
