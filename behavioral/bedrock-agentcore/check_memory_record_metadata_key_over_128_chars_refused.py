"""memory-record-metadata-key-over-128-chars-refused."""
from __future__ import annotations

import datetime as _dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-record-metadata-key-over-128-chars-refused"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_LIMIT = 128
_NAMESPACE = "/limits/metakey/"


def _left(ctx, cap: float) -> float:
    """Seconds to wait: ``cap``, or less when the check's own budget is nearly spent."""
    remaining = ctx.time_left()
    return cap if remaining is None else max(10.0, min(cap, remaining - 30.0))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _memory_name(ctx) -> str:
    raw = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_mdkey"))
    return raw[:48]


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of a transitional state; return when GetMemory 404s."""
    stop = time.monotonic() + 600.0
    sent = False
    pause = 2.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > stop:
            raise AssertionError(f"memory still present 600s into teardown (status {status!r})")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _active_memory(ctx, control) -> str:
    made = control.create_memory(
        name=_memory_name(ctx),
        description="sim2real metadata key length bound",
        eventExpiryDuration=3,
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    stop = time.monotonic() + _left(ctx, 420.0)
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status != "CREATING":
            break
        if time.monotonic() > stop:
            raise AssertionError("the memory was still CREATING when the wait ran out")
        time.sleep(2.0)
    assert status == "ACTIVE", f"the memory settled in {status!r}, not ACTIVE"
    return memory_id


def _row(ident: str, key: str) -> dict:
    return {
        "requestIdentifier": ident,
        "namespaces": [_NAMESPACE],
        "content": {"text": f"Warehouse note {ident} is labelled with a {len(key)}-character key."},
        "timestamp": _dt.datetime.now(_dt.timezone.utc),
        "metadata": {key: {"stringValue": "aisle-7"}},
    }


def _write_first(ctx, data, memory_id: str, rows: list) -> dict:
    """BatchCreateMemoryRecords, retried a few times while a new memory still refuses writes."""
    stop = time.monotonic() + _left(ctx, 120.0)
    for attempt in range(8):
        try:
            return data.batch_create_memory_records(memoryId=memory_id, records=rows)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or time.monotonic() > stop:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("the new memory never accepted its first record")


def _listed_texts(data, memory_id: str) -> dict:
    """Record id to content text for every record ListMemoryRecords returns under the namespace."""
    found, token = {}, None
    while True:
        args = {"memoryId": memory_id, "namespace": _NAMESPACE, "maxResults": 50}
        if token:
            args["nextToken"] = token
        page = data.list_memory_records(**args)
        found.update({s["memoryRecordId"]: s["content"].get("text") for s in page["memoryRecordSummaries"]})
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A memory record metadata key of exactly 128 characters is stored as written, while a key of
    129 characters is refused with ValidationException and no record is written for it.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)

    stem = "".join(c for c in ctx.unique_name("bin") if c.isalnum()) + "_"
    long_key = (stem * (_LIMIT // len(stem) + 1))[:_LIMIT]

    # Positive control: a key at the limit is accepted and read back unchanged.
    accepted_row = _row("key-at-limit", long_key)
    out = _write_first(ctx, data, memory_id, [accepted_row])
    assert out["failedRecords"] == [], f"the {_LIMIT}-character key failed: {out['failedRecords']!r}"
    written = [(r["requestIdentifier"], r["status"]) for r in out["successfulRecords"]]
    assert written == [("key-at-limit", "SUCCEEDED")], f"the write reported {out['successfulRecords']!r}"
    kept_id = out["successfulRecords"][0]["memoryRecordId"]

    refused_row = _row("key-over-limit", long_key + "z")
    code, message = _refusal(
        lambda: data.batch_create_memory_records(memoryId=memory_id, records=[refused_row])
    )
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'records.1.member.metadata' failed to satisfy "
        "constraint: Map keys must satisfy constraint: [Member must have length less than or "
        f"equal to {_LIMIT}, Member must have length greater than or equal to 1, Member must "
        "satisfy regular expression pattern: [a-zA-Z0-9\\s._:/=+@-]*]",
    ), f"the {_LIMIT + 1}-character key drew {code!r}: {message!r}"

    stop = time.monotonic() + _left(ctx, 90.0)
    while True:
        try:
            stored = data.get_memory_record(memoryId=memory_id, memoryRecordId=kept_id)["memoryRecord"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > stop:
                raise
        time.sleep(2.0)
    # The service adds its own x-amz-agentcore-memory-* keys beside the caller's.
    keys = sorted(k for k in stored.get("metadata", {}) if not k.startswith("x-amz-agentcore-memory-"))
    assert keys == [long_key], f"the stored record carries caller metadata keys {keys!r}"
    assert stored["metadata"][long_key] == {"stringValue": "aisle-7"}, (
        f"the value under the long key was stored as {stored['metadata'][long_key]!r}"
    )

    # A legal record written after the refusal: once it lists, a record stored by the refused call
    # would list beside it.
    fence = _row("after-refusal", "bin")
    out = data.batch_create_memory_records(memoryId=memory_id, records=[fence])
    assert out["failedRecords"] == [], f"the write after the refusal failed: {out['failedRecords']!r}"
    fence_id = out["successfulRecords"][0]["memoryRecordId"]

    expected = {kept_id: accepted_row["content"]["text"], fence_id: fence["content"]["text"]}
    stop = time.monotonic() + _left(ctx, 90.0)
    listed = _listed_texts(data, memory_id)
    while not expected.keys() <= listed.keys() and time.monotonic() < stop:
        time.sleep(2.0)
        listed = _listed_texts(data, memory_id)
    refused_text = refused_row["content"]["text"]
    assert refused_text not in listed.values(), (
        f"ListMemoryRecords under {_NAMESPACE!r} lists a record carrying the refused row's text"
    )
    assert listed == expected, (
        f"ListMemoryRecords under {_NAMESPACE!r} returned {len(listed)} record(s) with texts "
        f"{sorted(listed.values())!r}, expected only the two accepted ones {sorted(expected.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
