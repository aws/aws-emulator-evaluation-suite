"""batch-create-memory-records-metadata-key-over-128-chars-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-memory-records-metadata-key-over-128-chars-rejected"
GROUP = "memory-metadata-limits"
SERVICES = ["bedrock-agentcore"]

_KEY_LIMIT = 128


def _long_key(length: int) -> str:
    """A record metadata key of ``length`` characters in the documented key alphabet."""
    return ("tenant/site=north@" + "q" * length)[:length]


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the over-long key was accepted; BatchCreateMemoryRecords answered {answer!r}")


def _memory_name(ctx) -> str:
    raw = "".join(ch for ch in ctx.unique_name("sim2realrecky") if ch.isalnum())
    return ("m" + raw)[:48]


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of CREATING, then wait until a read finds it gone."""
    deadline = time.monotonic() + 600
    requested = False
    pause = 1.0
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and status in ("ACTIVE", "FAILED"):
            control.delete_memory(memoryId=memory_id)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present after 600 s in status {status!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _await_active(control, memory_id: str) -> None:
    deadline = time.monotonic() + 420
    pause = 1.0
    status = None
    while time.monotonic() < deadline:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED":
            raise AssertionError("the memory reached FAILED instead of ACTIVE")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"the memory was not ACTIVE within 420 s; last status {status!r}")


def _record(request_id: str, namespace: str, key: str) -> dict:
    return {"requestIdentifier": request_id, "namespaces": [namespace],
            "content": {"text": "the customer prefers delivery before noon"},
            "timestamp": datetime.now(timezone.utc), "metadata": {key: {"stringValue": "north"}}}


def _visible(data, memory_id: str, record_id: str) -> dict:
    """GetMemoryRecord, polled while the new record is not yet readable."""
    deadline = time.monotonic() + 120
    pause = 1.0
    while True:
        try:
            return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the created memory record never became readable in 120 s")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A memory record written with a 128-character metadata key keeps that key on read, while a
    batch carrying a 129-character key is refused with ValidationException and writes nothing.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    created = control.create_memory(
        name=_memory_name(ctx), eventExpiryDuration=3,
        description="sim2real memory holding records with long metadata keys",
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    _await_active(control, memory_id)

    namespace = f"orders/{ctx.unique_name('buyer')}"
    at_limit, over_limit = _long_key(_KEY_LIMIT), _long_key(_KEY_LIMIT + 1)
    assert (len(at_limit), len(over_limit)) == (128, 129), "the probe keys have the wrong lengths"

    written = data.batch_create_memory_records(
        memoryId=memory_id, records=[_record("kept", namespace, at_limit)])
    assert written["failedRecords"] == [], f"the 128-character key record failed: {written!r}"
    assert [r["requestIdentifier"] for r in written["successfulRecords"]] == ["kept"], (
        f"successfulRecords was {written['successfulRecords']!r}, expected the one record"
    )
    record_id = written["successfulRecords"][0]["memoryRecordId"]
    ctx.on_cleanup(lambda rid=record_id: data.delete_memory_record(
        memoryId=memory_id, memoryRecordId=rid))

    stored = _visible(data, memory_id, record_id)
    assert stored.get("metadata", {}).get(at_limit) == {"stringValue": "north"}, (
        f"GetMemoryRecord returned metadata keys {sorted(stored.get('metadata') or {})!r}"
    )

    code, message = _refused(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_record("refused", namespace, over_limit)]))
    expected = (
        "1 validation error detected: Value at 'records.1.member.metadata' failed to satisfy "
        "constraint: Map keys must satisfy constraint: [Member must have length less than or "
        f"equal to {_KEY_LIMIT}, Member must have length greater than or equal to 1, Member must "
        r"satisfy regular expression pattern: [a-zA-Z0-9\s._:/=+@-]*]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 129-character record metadata key was answered {code!r} with message {message!r}"
    )

    deadline, listed = time.monotonic() + 120, []
    while record_id not in listed and time.monotonic() < deadline:
        listed, token = [], None
        while True:
            page = data.list_memory_records(memoryId=memory_id, namespace=namespace,
                                            **({"nextToken": token} if token else {}))
            listed.extend(r["memoryRecordId"] for r in page["memoryRecordSummaries"])
            token = page.get("nextToken")
            if not token:
                break
        if record_id not in listed:
            time.sleep(2)
    assert listed == [record_id], (
        f"the namespace holds {len(listed)} record(s) after the refused batch, expected only the kept one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
