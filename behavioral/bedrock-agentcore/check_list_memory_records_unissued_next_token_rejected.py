"""list-memory-records-unissued-next-token-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# A well-formed base64 string ListMemoryRecords never handed out.
_FORGED_TOKEN = "c2ltMnJlYWwtdG9rZW4tbmV2ZXItaXNzdWVk"
_FORGED_MESSAGE = "Provided next token is not valid"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_memory(control, memory_id: str) -> None:
    """Delete the memory once it is out of a transition and wait until GetMemory says it is gone."""
    deadline = time.monotonic() + 300
    asked = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status in ("ACTIVE", "FAILED"):
            control.delete_memory(memoryId=memory_id)
            asked = True
        time.sleep(2)
    raise AssertionError(f"memory still present {300}s after its delete was requested")


def _active_memory(ctx, control) -> str:
    name = "simrealmrtok" + ctx.unique_name("").replace("-", "")[:24]
    memory = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    status = _until(
        lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        budget_s=300,
        what="the new memory leaving CREATING",
    )
    assert status == "ACTIVE", f"memory settled in {status!r}, expected 'ACTIVE'"
    return memory_id


def _write_records(data, memory_id: str, namespace: str, texts: list[str]) -> set[str]:
    """BatchCreateMemoryRecords, retried only while a just-ACTIVE memory still refuses writes."""
    now = dt.datetime.now(dt.timezone.utc)
    records = [
        {"requestIdentifier": f"rec{i}", "namespaces": [namespace],
         "content": {"text": text}, "timestamp": now}
        for i, text in enumerate(texts)
    ]
    for attempt in range(10):
        try:
            out = data.batch_create_memory_records(memoryId=memory_id, records=records)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "not active" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("BatchCreateMemoryRecords kept refusing the ACTIVE memory as not active")
    assert out["failedRecords"] == [], f"some records were not written: {out['failedRecords']!r}"
    return {r["memoryRecordId"] for r in out["successfulRecords"]}


def _walk(data, memory_id: str, namespace: str) -> list[str]:
    """Every record id across one-record pages, in the order the pages returned them."""
    ids: list[str] = []
    kwargs = {"memoryId": memory_id, "namespace": namespace, "maxResults": 1}
    for _ in range(20):
        page = data.list_memory_records(**kwargs)
        ids.extend(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token
    raise AssertionError(f"ListMemoryRecords kept issuing tokens after 20 pages; ids so far {ids!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMemoryRecords follows the nextToken it issued to the next record, and refuses a token
    it never issued with InvalidInputException, while the issued token keeps working after it.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _active_memory(ctx, control)
    namespace = "paging/" + ctx.unique_name("ns").replace("-", "")
    written = _write_records(
        data, memory_id, namespace,
        ["The user's favourite colour is teal.", "The user lives near a lighthouse.",
         "The user plays the cello on weekends."],
    )
    assert len(written) == 3, f"expected 3 record ids from the batch write, got {len(written)}"

    walked = _until(
        lambda: _walk(data, memory_id, namespace),
        lambda ids: set(ids) == written,
        budget_s=120,
        what="all three written records appearing across one-record pages",
    )
    assert len(walked) == len(set(walked)), f"a record repeated across pages: {walked!r}"

    first = data.list_memory_records(memoryId=memory_id, namespace=namespace, maxResults=1)
    issued = first.get("nextToken")
    assert len(first["memoryRecordSummaries"]) == 1, (
        f"maxResults=1 returned {len(first['memoryRecordSummaries'])} summaries"
    )
    assert issued, "a first page of one record out of three carried no nextToken"
    first_id = first["memoryRecordSummaries"][0]["memoryRecordId"]

    code, message = _refusal(
        lambda: data.list_memory_records(
            memoryId=memory_id, namespace=namespace, maxResults=1, nextToken=_FORGED_TOKEN
        )
    )
    assert (code, message) == ("InvalidInputException", _FORGED_MESSAGE), (
        f"an unissued nextToken was answered {code!r} {message!r}, expected "
        f"'InvalidInputException' {_FORGED_MESSAGE!r}"
    )

    second = data.list_memory_records(
        memoryId=memory_id, namespace=namespace, maxResults=1, nextToken=issued
    )
    second_ids = [s["memoryRecordId"] for s in second["memoryRecordSummaries"]]
    assert len(second_ids) == 1 and second_ids[0] in written and second_ids[0] != first_id, (
        f"the issued token led to {second_ids!r}; expected one other written record than the "
        "first page's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
