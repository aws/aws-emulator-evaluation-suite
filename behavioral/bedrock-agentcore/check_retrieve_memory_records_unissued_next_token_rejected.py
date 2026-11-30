"""retrieve-memory-records-unissued-next-token-rejected."""
from __future__ import annotations

import datetime as _dt
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-memory-records-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_FACTS = (
    "The visitor prefers green apples for baking pies.",
    "The visitor prefers red apples for eating fresh.",
    "The visitor prefers yellow apples for apple sauce.",
)
_BAD_TOKEN_MESSAGE = "Provided next token is not valid"


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """RetrieveMemoryRecords refuses a nextToken it never issued with InvalidInputException,
    while the same search without the token returns exactly the records stored in the namespace.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_RetrieveMemoryRecords.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _active_memory(ctx, control)
    namespace = f"/orchard/{uuid.uuid4().hex[:12]}/"
    stamp = _dt.datetime.now(_dt.timezone.utc)
    records = [
        {
            "requestIdentifier": f"fact-{i}",
            "namespaces": [namespace],
            "content": {"text": text},
            "timestamp": stamp,
        }
        for i, text in enumerate(_FACTS)
    ]
    batch = _poll(
        lambda: _batch_create(data, memory_id, records),
        lambda r: r is not None,
        timeout_s=90.0,
        what="BatchCreateMemoryRecords accepted by the new memory",
    )
    assert batch["failedRecords"] == [], f"failedRecords: {batch['failedRecords']!r}"
    stored = {r["memoryRecordId"] for r in batch["successfulRecords"]}
    assert len(stored) == len(_FACTS), (
        f"expected {len(_FACTS)} distinct stored records, got {len(stored)}: {batch!r}"
    )

    criteria = {"searchQuery": "Which apples does the visitor prefer?", "topK": len(_FACTS)}

    def search(**extra):
        return data.retrieve_memory_records(
            memoryId=memory_id, namespace=namespace, searchCriteria=criteria, **extra
        )

    # Positive control: the search converges on exactly the stored records, with no further page.
    before = _poll(
        search,
        lambda r: _ids(r) == stored,
        timeout_s=120.0,
        what="RetrieveMemoryRecords returns every stored record",
    )
    assert before.get("nextToken") is None, (
        f"a search covering every record issued nextToken {before.get('nextToken')!r}, "
        "expected none"
    )

    # The refusal: a token this memory never issued.
    forged = f"unissued{uuid.uuid4().hex}"
    status, code, message = _refusal(lambda: search(nextToken=forged))
    assert (status, code, message) == (400, "InvalidInputException", _BAD_TOKEN_MESSAGE), (
        "RetrieveMemoryRecords with an unissued nextToken returned "
        f"{(status, code, message)!r}, expected "
        f"{(400, 'InvalidInputException', _BAD_TOKEN_MESSAGE)!r}"
    )

    # The identical search without the token still succeeds and returns the same records.
    after = search()
    assert _ids(after) == stored, (
        f"after the refusal the search returned {sorted(_ids(after))!r}, "
        f"expected {sorted(stored)!r}"
    )
    texts = sorted(r["content"]["text"] for r in after["memoryRecordSummaries"])
    assert texts == sorted(_FACTS), f"retrieved texts {texts!r}, expected {sorted(_FACTS)!r}"
    assert all(namespace in r["namespaces"] for r in after["memoryRecordSummaries"]), (
        f"a retrieved record lies outside {namespace!r}: {after['memoryRecordSummaries']!r}"
    )


def _ids(resp) -> set:
    return {r["memoryRecordId"] for r in resp["memoryRecordSummaries"]}


def _batch_create(data, memory_id, records):
    """The batch write, or None while a just-ACTIVE memory still answers that it is not active."""
    try:
        return data.batch_create_memory_records(
            memoryId=memory_id, records=records, clientToken=str(uuid.uuid4())
        )
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationException" and "not active" in err.get("Message", ""):
            return None
        raise


def _active_memory(ctx, control) -> str:
    name = "sim2realrmr" + ctx.unique_name("").replace("-", "")[:20]
    created = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda m=memory_id: _delete_memory(control, m))
    status = _poll(
        lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        timeout_s=300.0,
        what="the new memory leaves CREATING",
    )
    assert status == "ACTIVE", f"memory reached {status!r}, expected 'ACTIVE'"
    return memory_id


def _delete_memory(control, memory_id) -> None:
    """Delete the memory and confirm AWS accepted it: gone, or DELETING in the background."""
    try:
        control.delete_memory(memoryId=memory_id)
        _poll(
            lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
            lambda s: s == "DELETING",
            timeout_s=30.0,
            what="the memory enters DELETING",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


def _refusal(fn):
    """(HTTP status, code, message) of the refused call; raises if the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(probe, done, *, timeout_s, what):
    """Read until ``done`` holds; raise naming the last read when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not done(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {timeout_s}s; last read {last!r}")
        time.sleep(2.0)
        last = probe()
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
