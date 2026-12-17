"""list-memory-records-six-metadata-filters-rejected."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-six-metadata-filters-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_NAMESPACE = "/desk/orders/"
# Six indexed keys: the first five make the accepted filter set, the sixth tips it over the limit.
_SHARED = {"tier": "gold", "channel": "phone", "team": "returns", "stage": "open", "lang": "de"}
_SIXTH = ("site", "north")
_TEXT = "The parcel for order 4471 arrived with a cracked lid and needs a replacement."


def _poll(ctx, read, done, *, what, limit_s):
    """Read until ``done`` holds, within the check's remaining budget; raise naming the last read."""
    left = ctx.time_left()
    budget = limit_s if left is None else min(limit_s, max(left - 90.0, 5.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answered = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answered!r}")


def _equals(key, value):
    return {"left": {"metadataKey": key}, "operator": "EQUALS_TO",
            "right": {"metadataValue": {"stringValue": value}}}


def _listed(data, memory_id, filters):
    """Every record id ListMemoryRecords returns under the namespace for ``filters``."""
    ids, token = set(), None
    while True:
        args = {"memoryId": memory_id, "namespace": _NAMESPACE, "metadataFilters": filters,
                "maxResults": 50}
        if token:
            args["nextToken"] = token
        page = data.list_memory_records(**args)
        ids.update(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids


def _drop_memory(control, memory_id):
    """Delete the memory once it is out of a transitional state and wait until it is gone."""
    deadline = time.monotonic() + 600.0
    asked = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING") and not asked:
            try:
                control.delete_memory(memoryId=memory_id)
                asked = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        time.sleep(2.0)
    raise AssertionError(f"memory {memory_id} still present 600s into teardown")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMemoryRecords ANDs five metadata filters, so a record differing in one filtered value
    drops out, and refuses a sixth filter with ValidationException while five still answer.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    unchecked = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))

    keys = [*_SHARED, _SIXTH[0]]
    name = ctx.unique_name("sim2real_mdfilt_").replace("-", "_")[:48]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, description="sim2real metadata filter count",
        indexedKeys=[{"key": k, "type": "STRING"} for k in keys], tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))

    status = _poll(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
                   lambda s: s != "CREATING", what="memory leaving CREATING", limit_s=600.0)
    assert status == "ACTIVE", f"memory settled in {status!r}, expected ACTIVE"

    now = _dt.datetime.now(_dt.timezone.utc)
    full = {k: {"stringValue": v} for k, v in _SHARED.items()}
    full[_SIXTH[0]] = {"stringValue": _SIXTH[1]}
    twin = dict(full, stage={"stringValue": "closed"})
    rows = [
        {"requestIdentifier": "matching", "namespaces": [_NAMESPACE], "content": {"text": _TEXT},
         "timestamp": now, "metadata": full},
        {"requestIdentifier": "off-by-stage", "namespaces": [_NAMESPACE],
         "content": {"text": _TEXT}, "timestamp": now, "metadata": twin},
    ]
    written = None
    for _ in range(10):
        try:
            written = data.batch_create_memory_records(memoryId=memory_id, records=rows)
            break
        except ClientError as exc:
            # A just-ACTIVE memory can refuse its first write for a short while.
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            time.sleep(2.0)
    assert written is not None, "the memory never accepted the two records"
    assert written["failedRecords"] == [], f"record writes failed: {written['failedRecords']!r}"
    made = {r["requestIdentifier"]: r["memoryRecordId"] for r in written["successfulRecords"]}
    assert set(made) == {"matching", "off-by-stage"}, f"write reported {written!r}"
    for rid in made.values():
        ctx.on_cleanup(lambda r=rid: _forget(data, memory_id, r))

    four = [_equals(k, _SHARED[k]) for k in ("tier", "channel", "team", "lang")]
    both = _poll(ctx, lambda: _listed(data, memory_id, four),
                 lambda ids: set(made.values()) <= ids, what="both records under four filters",
                 limit_s=180.0)
    assert both == set(made.values()), f"four filters returned {len(both)} records, expected 2"

    five = [*four, _equals("stage", _SHARED["stage"])]
    narrowed = _listed(data, memory_id, five)
    assert narrowed == {made["matching"]}, (
        f"five filters returned {len(narrowed)} record(s); expected only the one whose stage matches"
        f" (off-by-stage included: {made['off-by-stage'] in narrowed})"
    )

    six = [*five, _equals(*_SIXTH)]
    got = _refusal(lambda: unchecked.list_memory_records(
        memoryId=memory_id, namespace=_NAMESPACE, metadataFilters=six))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'metadataFilters' failed to satisfy constraint: "
        "Member must have length less than or equal to 5"
    )), f"six filters were answered with {got!r}"

    again = _listed(data, memory_id, five)
    assert again == {made["matching"]}, (
        f"after the refusal, five filters returned {len(again)} record(s), expected 1"
    )


def _forget(data, memory_id, record_id):
    """Delete one memory record; already gone is fine."""
    try:
        data.delete_memory_record(memoryId=memory_id, memoryRecordId=record_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
