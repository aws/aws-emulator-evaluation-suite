"""list-memory-records-forged-next-token-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-forged-next-token-rejected"
GROUP = "memory-records"
SERVICES = ["bedrock-agentcore"]

NAMESPACE = "/orchard/notes/"


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListMemoryRecords refuses a nextToken it never issued with InvalidInputException, while the
    token it returned for a one-record page resumes the listing at the other record.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _new_memory(ctx, control)
    created = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[
            {
                "requestIdentifier": f"pear{i}",
                "namespaces": [NAMESPACE],
                "content": {"text": f"Pear tree {i} flowered in the north row."},
                "timestamp": datetime.now(timezone.utc),
            }
            for i in (1, 2)
        ],
    )
    assert created["failedRecords"] == [], f"records refused: {created['failedRecords']!r}"
    own = {r["memoryRecordId"] for r in created["successfulRecords"]}
    assert len(own) == 2, f"expected two record ids, got {created['successfulRecords']!r}"

    first = _first_page_holding_both(ctx, data, memory_id, own)
    token = first.get("nextToken")
    assert token, f"a one-record page of two records carried no nextToken: {first!r}"
    first_ids = [r["memoryRecordId"] for r in first["memoryRecordSummaries"]]
    assert len(first_ids) == 1 and first_ids[0] in own, f"first page held {first_ids!r}"

    code, message = _refusal(lambda: data.list_memory_records(
        memoryId=memory_id, namespace=NAMESPACE, maxResults=1, nextToken="forged-page-marker"
    ))
    assert code == "InvalidInputException", f"forged token answered {code!r}: {message!r}"
    assert message == "Provided next token is not valid", f"unexpected message {message!r}"

    second = data.list_memory_records(
        memoryId=memory_id, namespace=NAMESPACE, maxResults=1, nextToken=token
    )
    second_ids = [r["memoryRecordId"] for r in second["memoryRecordSummaries"]]
    assert second_ids == sorted(own - set(first_ids)), (
        f"the issued token resumed at {second_ids!r}, expected the record not on page one"
    )


def _first_page_holding_both(ctx, data, memory_id, own):
    """The maxResults=1 first page, once a full listing shows both records (writes index lazily)."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 60)
    while True:
        listed = data.list_memory_records(memoryId=memory_id, namespace=NAMESPACE)
        seen = {r["memoryRecordId"] for r in listed["memoryRecordSummaries"]}
        if seen == own:
            return data.list_memory_records(memoryId=memory_id, namespace=NAMESPACE, maxResults=1)
        assert time.monotonic() < deadline, f"listing settled on {sorted(seen)!r}, not both records"
        time.sleep(2)


def _new_memory(ctx, control) -> str:
    """A memory with no strategies, deleted at cleanup, once it reports ACTIVE."""
    name = ctx.unique_name("sim2real_lmr").replace("-", "_")[:48]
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
