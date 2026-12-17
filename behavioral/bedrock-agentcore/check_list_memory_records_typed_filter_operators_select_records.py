"""list-memory-records-typed-filter-operators-select-records."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-typed-filter-operators-select-records"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore"]

_SPACE = "/fleet/tickets/"
# Three tickets: a numeric score, a label list, and an owner only the middle one carries.
_TICKETS = {
    "low": {"score": {"numberValue": 3}, "labels": {"stringListValue": ["urgent", "billing"]}},
    "mid": {"score": {"numberValue": 7}, "labels": {"stringListValue": ["billing"]},
            "owner": {"stringValue": "dana"}},
    "high": {"score": {"numberValue": 12}, "labels": {"stringListValue": ["urgent"]}},
}


def _settle(ctx, read, good, *, what, cap_s):
    """Re-read until ``good`` holds inside the remaining budget; raise with the last value."""
    rest = ctx.time_left()
    cap = cap_s if rest is None else min(cap_s, max(rest - 90.0, 5.0))
    stop = time.monotonic() + cap
    while True:
        value = read()
        if good(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} not observed within {cap:.0f}s; last {value!r}")
        time.sleep(2.0)


def _f(key, operator, value=None):
    expr = {"left": {"metadataKey": key}, "operator": operator}
    if value is not None:
        expr["right"] = {"metadataValue": value}
    return expr


def _select(data, memory_id, filters):
    """Every record id ListMemoryRecords returns in the namespace for ``filters``."""
    out, token = set(), None
    while True:
        req = {"memoryId": memory_id, "namespace": _SPACE, "metadataFilters": filters}
        if token:
            req["nextToken"] = token
        page = data.list_memory_records(**req)
        out |= {s["memoryRecordId"] for s in page["memoryRecordSummaries"]}
        token = page.get("nextToken")
        if not token:
            return out


def _delete_memory(control, memory_id):
    """Delete the memory outside a transitional state, then wait until it reads not-found."""
    stop = time.monotonic() + 600.0
    done = False
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not done and state not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            done = True
        time.sleep(2.0)
    raise AssertionError(f"memory {memory_id} remained 600s after teardown started")


def _delete_record(data, memory_id, record_id):
    try:
        data.delete_memory_record(memoryId=memory_id, memoryRecordId=record_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMemoryRecords applies typed metadata operators: GREATER_THAN is strict and
    LESS_THAN_OR_EQUALS inclusive on a NUMBER, CONTAINS matches a STRINGLIST element, NOT_EXISTS absence.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_typedop_").replace("-", "_")[:48], eventExpiryDuration=3,
        indexedKeys=[{"key": "score", "type": "NUMBER"}, {"key": "labels", "type": "STRINGLIST"},
                     {"key": "owner", "type": "STRING"}],
        tags={"sim2real": CHECK}, description="sim2real typed metadata operators",
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _delete_memory(control, mid))

    state = _settle(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                    lambda s: s != "CREATING", what="memory leaving CREATING", cap_s=600.0)
    assert state == "ACTIVE", f"memory ended in {state!r}, expected ACTIVE"

    when = datetime.now(timezone.utc)
    rows = [{"requestIdentifier": label, "namespaces": [_SPACE],
             "content": {"text": f"Ticket {label} concerns a delayed invoice for a fleet customer."},
             "timestamp": when, "metadata": meta} for label, meta in _TICKETS.items()]
    result = None
    for _ in range(10):
        try:
            result = data.batch_create_memory_records(memoryId=memory_id, records=rows)
            break
        except ClientError as exc:
            # A freshly ACTIVE memory can briefly refuse record writes.
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            time.sleep(2.0)
    assert result is not None, "the memory never accepted the tickets"
    assert result["failedRecords"] == [], f"ticket writes failed: {result['failedRecords']!r}"
    rid = {r["requestIdentifier"]: r["memoryRecordId"] for r in result["successfulRecords"]}
    assert set(rid) == set(_TICKETS), f"write answered {result!r}"
    for record_id in rid.values():
        ctx.on_cleanup(lambda r=record_id: _delete_record(data, memory_id, r))

    def named(ids):
        return sorted(label for label, r in rid.items() if r in ids)

    every = _settle(ctx, lambda: _select(data, memory_id, [_f("score", "EXISTS")]),
                    lambda ids: set(rid.values()) <= ids, what="all three tickets indexed",
                    cap_s=180.0)
    assert named(every) == ["high", "low", "mid"], f"EXISTS on score found {named(every)!r}"

    above = _select(data, memory_id, [_f("score", "GREATER_THAN", {"numberValue": 7})])
    assert named(above) == ["high"], f"score > 7 selected {named(above)!r}, expected ['high']"

    at_most = _select(data, memory_id, [_f("score", "LESS_THAN_OR_EQUALS", {"numberValue": 7})])
    assert named(at_most) == ["low", "mid"], (
        f"score <= 7 selected {named(at_most)!r}, expected ['low', 'mid']"
    )

    urgent = _select(data, memory_id, [_f("labels", "CONTAINS", {"stringValue": "urgent"})])
    assert named(urgent) == ["high", "low"], (
        f"labels CONTAINS 'urgent' selected {named(urgent)!r}, expected ['high', 'low']"
    )

    unowned = _select(data, memory_id, [_f("owner", "NOT_EXISTS")])
    assert named(unowned) == ["high", "low"], (
        f"owner NOT_EXISTS selected {named(unowned)!r}, expected ['high', 'low']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
