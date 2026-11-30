"""batch-create-memory-records-failed-entries-rejected-and-not-stored."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-failed-entries-rejected-and-not-stored"
GROUP = "partial-batch"
SERVICES = ["bedrock-agentcore"]

NAMESPACE = "/sim2real/batch/"
MISSING_STRATEGY = "absentstrategy0001"
RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One BatchCreateMemoryRecords call stores its valid entries and reports each invalid one in
    failedRecords with its own numeric errorCode and message; only the stored ones are listable.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id, memory_shape = _memory_ready(ctx, control)

    stamp = dt.datetime.now(dt.timezone.utc)

    def entry(rid, **override):
        body = {"requestIdentifier": rid, "namespaces": [NAMESPACE],
                "content": {"text": f"note for {rid}"}, "timestamp": stamp}
        body.update(override)
        return body

    answer = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[
            entry("kept-one"),
            entry("twice"),
            entry("twice"),
            entry("unknown-strategy", memoryStrategyId=MISSING_STRATEGY),
            entry("no-namespace", namespaces=[]),
        ],
    )

    stored = {r["requestIdentifier"]: r for r in answer["successfulRecords"]}
    assert sorted(stored) == ["kept-one", "twice"], (
        f"expected exactly kept-one and twice stored, got {sorted(stored)!r}"
    )
    for rid, row in stored.items():
        assert row["status"] == "SUCCEEDED", f"stored entry {rid} has status {row['status']!r}"
        assert RECORD_ID.fullmatch(row["memoryRecordId"]), (
            f"stored entry {rid} has a record id of length {len(row['memoryRecordId'])}, "
            "expected mem- followed by 36 to 46 of [a-zA-Z0-9_-]"
        )

    failed = {r["requestIdentifier"]: r for r in answer["failedRecords"]}
    assert (sorted(failed) == ["no-namespace", "twice", "unknown-strategy"]
            and len(answer["failedRecords"]) == 3), (
        f"expected one failed entry each for no-namespace, twice and unknown-strategy, "
        f"got {[r['requestIdentifier'] for r in answer['failedRecords']]!r}"
    )
    outcomes = {rid: (row["status"], row.get("errorCode")) for rid, row in failed.items()}
    assert outcomes == {"twice": ("FAILED", 409), "unknown-strategy": ("FAILED", 404),
                        "no-namespace": ("FAILED", 400)}, f"failed entry outcomes were {outcomes!r}"

    # Each message is graded by its fixed head and tail; the slot between is the memory's own id.
    duplicate = failed["twice"].get("errorMessage", "")
    assert (duplicate.startswith("Duplicate request identifier: ")
            and duplicate.endswith(": twice")), f"duplicate entry message was {duplicate!r}"
    absent = failed["unknown-strategy"].get("errorMessage", "")
    head = f"Memory strategy id: {MISSING_STRATEGY} does not exist for memory "
    assert absent.startswith(head) and absent.endswith("."), (
        f"unknown strategy message was {absent!r}"
    )
    assert memory_shape.fullmatch(absent[len(head):-1]), (
        "unknown strategy message does not name a memory id of the created memory's shape"
    )
    empty = failed["no-namespace"].get("errorMessage", "")
    assert (empty.startswith("Namespaces list cannot be empty.")
            and empty.endswith(" At least one namespace is required.")), (
        f"empty namespaces message was {empty!r}"
    )
    assert all("memoryRecordId" not in r for r in answer["failedRecords"]), (
        f"a failed entry was handed a record id: {answer['failedRecords']!r}"
    )

    # The namespace listing is a separate read; it converges on exactly the stored ids.
    want = {row["memoryRecordId"] for row in stored.values()}
    seen = _poll(lambda: _listed_ids(data, memory_id), lambda ids: ids == want, what="listing")
    assert seen == want, f"listed ids {sorted(seen)!r} differ from stored {sorted(want)!r}"
    texts = sorted(
        data.get_memory_record(memoryId=memory_id, memoryRecordId=rec_id)["memoryRecord"]["content"]["text"]
        for rec_id in want
    )
    assert texts == ["note for kept-one", "note for twice"], f"stored texts were {texts!r}"


def _listed_ids(data, memory_id):
    """Every record id ListMemoryRecords returns for the check's namespace, across pages."""
    ids, token = set(), None
    while True:
        kwargs = {"memoryId": memory_id, "namespace": NAMESPACE}
        if token:
            kwargs["nextToken"] = token
        page = data.list_memory_records(**kwargs)
        ids |= {s["memoryRecordId"] for s in page["memoryRecordSummaries"]}
        token = page.get("nextToken")
        if not token:
            return ids


def _memory_ready(ctx, control):
    """A strategy-free memory of the check's own, deleted at cleanup, once it reads ACTIVE; also
    the pattern its id follows: the memory name, a hyphen and ten alphanumerics."""
    name = "sim2real_" + ctx.unique_name("b").replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop(control, mid))
    shape = re.compile(re.escape(name) + r"-[a-zA-Z0-9]{10}")
    assert shape.fullmatch(memory_id), (
        f"memory id of length {len(memory_id)} is not the memory name, a hyphen and ten alphanumerics"
    )
    _poll(lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
          lambda s: s == "ACTIVE", what="memory status", budget_s=_budget_s(ctx, 420))
    return memory_id, shape


def _drop(control, memory_id):
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _poll(read, done, *, what, budget_s=60.0):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never converged in {budget_s:.0f}s; last {value!r}")
        time.sleep(2)
        value = read()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
