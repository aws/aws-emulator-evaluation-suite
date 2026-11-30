"""delete-memory-record-unnormalized-namespace-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-memory-record-unnormalized-namespace-rejected"
GROUP = "memory-records"
SERVICES = ["bedrock-agentcore"]


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteMemoryRecord refuses a namespace without one leading and one trailing '/' and keeps the
    record; the record is stored under the normalized form, and that form deletes it.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _new_memory(ctx, control)
    created = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[{
            "requestIdentifier": "kiln1",
            "namespaces": ["pottery/glazes"],
            "content": {"text": "The blue glaze cracks above cone six."},
            "timestamp": datetime.now(timezone.utc),
        }],
    )
    assert created["failedRecords"] == [], f"record refused: {created['failedRecords']!r}"
    record_id = created["successfulRecords"][0]["memoryRecordId"]

    stored = _readable(ctx, data, memory_id, record_id)
    assert stored["namespaces"] == ["/pottery/glazes/"], (
        f"record stored under {stored['namespaces']!r}, expected the normalized namespace"
    )

    code, message = _refusal(lambda: data.delete_memory_record(
        memoryId=memory_id, memoryRecordId=record_id, namespace="pottery/glazes"
    ))
    assert code == "ValidationException", f"bare namespace answered {code!r}: {message!r}"
    assert message == (
        "namespace 'pottery/glazes' is not normalized. Use one leading and one trailing '/'."
    ), f"unexpected message {message!r}"

    kept = data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)["memoryRecord"]
    assert kept["content"] == {"text": "The blue glaze cracks above cone six."}, (
        f"the refused delete changed the record: {kept['content']!r}"
    )

    deleted = data.delete_memory_record(
        memoryId=memory_id, memoryRecordId=record_id, namespace="/pottery/glazes/"
    )
    assert deleted["memoryRecordId"] == record_id, f"delete echoed {deleted['memoryRecordId']!r}"

    gone_code, gone_message = _refusal(
        lambda: data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id)
    )
    assert gone_code == "ResourceNotFoundException", (
        f"read after delete answered {gone_code!r}: {gone_message!r}"
    )


def _readable(ctx, data, memory_id, record_id) -> dict:
    """The record once GetMemoryRecord serves it; a batch write may become readable lazily."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 60)
    while True:
        try:
            return data.get_memory_record(
                memoryId=memory_id, memoryRecordId=record_id
            )["memoryRecord"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        assert time.monotonic() < deadline, "the written record never became readable"
        time.sleep(2)


def _new_memory(ctx, control) -> str:
    """A strategy-less memory, deleted at cleanup, once it reports ACTIVE."""
    name = ctx.unique_name("sim2real_dmr").replace("-", "_")[:48]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    deadline = time.monotonic() + _budget_s(ctx, 600.0, 120)
    while True:
        status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if status == "ACTIVE":
            return memory_id
        assert status == "CREATING", f"memory reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, f"memory still {status!r} at the deadline"
        time.sleep(2)


def _drop_memory(control, memory_id) -> None:
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
