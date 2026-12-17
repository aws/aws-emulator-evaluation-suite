"""list-memory-records-unindexed-key-filter-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-unindexed-key-filter-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_NS = "/garden/plots/"
_INDEXED = "bed"
_PLAIN = "soil"


def _until(ctx, fetch, ok, *, about, most_s):
    """Repeat ``fetch`` until ``ok`` holds, never past the check budget; raise on expiry."""
    left = ctx.time_left()
    span = most_s if left is None else min(most_s, max(left - 90.0, 5.0))
    end = time.monotonic() + span
    while True:
        got = fetch()
        if ok(got):
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"{about}: still not true after {span:.0f}s, last {got!r}")
        time.sleep(2.0)


def _refused(fn):
    """The refusal's (code, message); a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused; it returned {out!r}")


def _where(key, value):
    return [{"left": {"metadataKey": key}, "operator": "EQUALS_TO",
             "right": {"metadataValue": {"stringValue": value}}}]


def _ids(data, memory_id, filters):
    """Record ids matching ``filters`` in the namespace, every page."""
    found, nxt = set(), None
    while True:
        kw = {"memoryId": memory_id, "namespace": _NS, "metadataFilters": filters}
        if nxt:
            kw["nextToken"] = nxt
        page = data.list_memory_records(**kw)
        found |= {s["memoryRecordId"] for s in page["memoryRecordSummaries"]}
        nxt = page.get("nextToken")
        if not nxt:
            return found


def _purge(control, memory_id):
    """Delete the memory when it is not mid-transition; wait for not-found."""
    end = time.monotonic() + 600.0
    issued = False
    while time.monotonic() < end:
        try:
            phase = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not issued and phase not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            issued = True
        time.sleep(2.0)
    raise AssertionError(f"memory {memory_id} survived 600s of teardown")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A metadata filter is accepted only on a key the memory indexes: ListMemoryRecords finds a
    record by its indexed key but refuses a filter on a key the record stores yet the memory does not index.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_unidx_").replace("-", "_")[:48], eventExpiryDuration=3,
        indexedKeys=[{"key": _INDEXED, "type": "STRING"}], tags={"sim2real": CHECK},
        description="sim2real unindexed metadata key filter",
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _purge(control, mid))

    phase = _until(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                   lambda s: s != "CREATING", about="memory leaving CREATING", most_s=600.0)
    assert phase == "ACTIVE", f"memory reached {phase!r}, expected ACTIVE"

    row = {"requestIdentifier": "plot-seven", "namespaces": [_NS],
           "content": {"text": "Plot seven grows tomatoes in raised beds of sandy loam."},
           "timestamp": datetime.now(timezone.utc),
           "metadata": {_INDEXED: {"stringValue": "raised"}, _PLAIN: {"stringValue": "loam"}}}
    reply = None
    for _ in range(10):
        try:
            reply = data.batch_create_memory_records(memoryId=memory_id, records=[row])
            break
        except ClientError as exc:
            # Right after turning ACTIVE the memory may refuse writes for a moment.
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            time.sleep(2.0)
    assert reply is not None, "the memory never accepted the record"
    assert reply["failedRecords"] == [], f"the write failed: {reply['failedRecords']!r}"
    record_id = reply["successfulRecords"][0]["memoryRecordId"]
    ctx.on_cleanup(lambda r=record_id: _drop_record(data, memory_id, r))

    hit = _until(ctx, lambda: _ids(data, memory_id, _where(_INDEXED, "raised")),
                 lambda ids: record_id in ids, about="the record matching its indexed key",
                 most_s=180.0)
    assert hit == {record_id}, f"the indexed-key filter returned {len(hit)} records, expected 1"

    stored = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    assert stored.get("metadata", {}).get(_PLAIN) == {"stringValue": "loam"}, (
        f"the record should carry the unindexed key; its metadata is {stored.get('metadata')!r}"
    )

    got = _refused(lambda: data.list_memory_records(
        memoryId=memory_id, namespace=_NS, metadataFilters=_where(_PLAIN, "loam")))
    assert got == ("ValidationException", f"Filter key '{_PLAIN}' is not a valid filter key"), (
        f"a filter on an unindexed key was answered with {got!r}"
    )

    still = _ids(data, memory_id, _where(_INDEXED, "raised"))
    assert still == {record_id}, f"after the refusal the indexed filter found {len(still)} records"


def _drop_record(data, memory_id, record_id):
    try:
        data.delete_memory_record(memoryId=memory_id, memoryRecordId=record_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
