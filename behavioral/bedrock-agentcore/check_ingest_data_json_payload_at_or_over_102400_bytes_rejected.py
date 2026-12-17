"""ingest-data-json-payload-at-or-over-102400-bytes-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-data-json-payload-at-or-over-102400-bytes-rejected"
GROUP = "memory-ingest-limits"
SERVICES = ["bedrock-agentcore"]

_MAX_ITEM_BYTES = 102400


def _rejection(call):
    """The (code, message) pair ``call`` is refused with; acceptance raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the request should have been refused, yet it returned {answer!r}")


def _json_item(fact: str, size: int) -> dict:
    """A JSON payload item whose compact serialization is exactly ``size`` bytes."""
    doc = {"note": fact, "pad": ""}
    filler = size - len(json.dumps(doc, separators=(",", ":")).encode())
    doc["pad"] = "q" * filler
    assert len(json.dumps(doc, separators=(",", ":")).encode()) == size, "item size arithmetic is off"
    return {"inline": {"payload": [{"json": {"content": doc}}]}}


def _remove_memory(control, memory_id: str) -> None:
    """Send DeleteMemory once the memory is out of CREATING; tolerate only its not-found."""
    state = None
    for _ in range(20):
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETING":
            return
        if state != "CREATING":
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            return
        time.sleep(2)
    raise AssertionError(f"DeleteMemory never sent: memory still {state!r}")


def _namespace_records(data, memory_id: str, namespace: str) -> list:
    found = []
    for page in data.get_paginator("list_memory_records").paginate(memoryId=memory_id, namespace=namespace):
        found.extend(page["memoryRecordSummaries"])
    return found


def _poll(ctx, read, done, cap_s: float):
    """Re-read until ``done(value)`` or a deadline of ``cap_s`` within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (cap_s if left is None else max(10.0, min(cap_s, left - 45.0)))
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSON item of 102401 bytes breaks the 100 KB item limit and one of 102400 bytes the exclusive
    100 KB request limit; neither is extracted, while a 102399-byte item is accepted and extracted.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory = control.create_memory(
        name=ctx.unique_name("sim2real_ingest_size").replace("-", "_")[:48],
        eventExpiryDuration=7,
        memoryStrategies=[
            {"semanticMemoryStrategy": {"name": "trip_facts", "namespaceTemplates": ["/trips/{actorId}"]}}
        ],
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))

    state = memory["status"]
    if state == "CREATING":
        state = _poll(
            ctx, lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
            lambda s: s != "CREATING", 180.0,
        )
    assert state == "ACTIVE", f"memory reached {state!r} instead of ACTIVE"

    stamp = datetime.now(timezone.utc)
    below = data.ingest_data(
        memoryId=memory_id,
        source=_json_item("My next holiday is a cycling trip along the Danube in May.", _MAX_ITEM_BYTES - 1),
        contentTimestamp=stamp,
        actorId="below-limit-actor",
        sessionId="below-limit-session",
    )
    assert below["sessionId"] == "below-limit-session", (
        f"IngestData at {_MAX_ITEM_BYTES - 1} bytes echoed sessionId {below['sessionId']!r}"
    )

    whole = _rejection(
        lambda: data.ingest_data(
            memoryId=memory_id,
            source=_json_item("My next holiday is a hiking trip in the Dolomites in July.", _MAX_ITEM_BYTES),
            contentTimestamp=stamp,
            actorId="at-limit-actor",
        )
    )
    assert whole == (
        "ValidationException",
        f"Payload size of {_MAX_ITEM_BYTES} bytes exceeds the maximum allowed size of {_MAX_ITEM_BYTES} bytes",
    ), f"IngestData of a {_MAX_ITEM_BYTES}-byte request answered {whole!r}"

    refused = _rejection(
        lambda: data.ingest_data(
            memoryId=memory_id,
            source=_json_item("My next holiday is a sailing trip around Crete in June.", _MAX_ITEM_BYTES + 1),
            contentTimestamp=stamp,
            actorId="over-limit-actor",
        )
    )
    assert refused == (
        "ValidationException",
        f"JSON payload size of {_MAX_ITEM_BYTES + 1} bytes exceeds the maximum allowed size of "
        f"{_MAX_ITEM_BYTES} bytes",
    ), f"IngestData of a {_MAX_ITEM_BYTES + 1}-byte JSON item answered {refused!r}"

    # Extraction is asynchronous: the accepted item's records are the control that the
    # pipeline ran, after which neither refused actor may hold anything.
    extracted = _poll(ctx, lambda: _namespace_records(data, memory_id, "/trips/below-limit-actor"), bool, 240.0)
    assert extracted, f"the accepted {_MAX_ITEM_BYTES - 1}-byte item never produced a long-term record"

    for _ in range(5):
        for actor in ("at-limit-actor", "over-limit-actor"):
            stray = _namespace_records(data, memory_id, f"/trips/{actor}")
            assert stray == [], f"the refused request of {actor} produced {len(stray)} record(s): {stray!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
