"""list-memory-records-contains-filter-matches-whole-list-members."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-records-contains-filter-matches-whole-list-members"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

PALETTE_NS = "/palette/swatches/"
COLOR_KEY = "colors"


def _drop_memory(control, memory_id: str) -> None:
    """DeleteMemory, then read GetMemory until it answers not-found; any other failure raises."""
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 300.0
    while time.monotonic() < stop:
        try:
            control.get_memory(memoryId=memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("GetMemory still finds the memory 300s after DeleteMemory")


def _new_memory(ctx, control) -> str:
    """A strategy-less memory this check owns, ACTIVE before it is returned."""
    name = ctx.unique_name("sim2real_lim").replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, description="sim2real list contains filter",
        indexedKeys=[{"key": COLOR_KEY, "type": "STRINGLIST"}],
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop_memory(control, mid))
    stop = time.monotonic() + 420.0
    while True:
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        if state == "ACTIVE":
            return memory_id
        assert state != "FAILED", f"memory reached {state!r}, expected 'ACTIVE'"
        assert time.monotonic() < stop, f"memory still {state!r} after 420s, expected 'ACTIVE'"
        time.sleep(2.0)


def _write_once_active(fn):
    """Issue the first record write, retrying a bounded number of times while it says not active."""
    attempt = 0
    while True:
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            attempt += 1
            if err["Code"] != "ValidationException" or "active" not in err.get("Message", "").lower():
                raise
            if attempt >= 8:
                raise
        time.sleep(min(2.0 ** attempt, 8.0))


def _ids_in(data, memory_id: str, namespace: str) -> list[str]:
    """Every memoryRecordId ListMemoryRecords returns for ``namespace``, all pages."""
    ids: list[str] = []
    req = {"memoryId": memory_id, "namespace": namespace}
    while True:
        page = data.list_memory_records(**req)
        ids.extend(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        if not page.get("nextToken"):
            return ids
        req["nextToken"] = page["nextToken"]


def _matching(data, memory_id: str, member: str) -> set[str]:
    """Ids ListMemoryRecords returns under a CONTAINS filter for ``member``, all pages."""
    found: set[str] = set()
    req = {
        "memoryId": memory_id,
        "namespace": PALETTE_NS,
        "metadataFilters": [{
            "left": {"metadataKey": COLOR_KEY},
            "operator": "CONTAINS",
            "right": {"metadataValue": {"stringValue": member}},
        }],
    }
    while True:
        page = data.list_memory_records(**req)
        found.update(s["memoryRecordId"] for s in page["memoryRecordSummaries"])
        if not page.get("nextToken"):
            return found
        req["nextToken"] = page["nextToken"]


def _entry(ident: str, namespace: str, members: list[str]) -> dict:
    return {
        "requestIdentifier": ident,
        "namespaces": [namespace],
        "content": {"text": f"swatch card {ident}"},
        "timestamp": dt.datetime.now(dt.timezone.utc),
        "metadata": {COLOR_KEY: {"stringListValue": members}},
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CONTAINS filter on an indexed STRINGLIST key returns the records whose list holds that exact
    member, never one whose member merely starts with it, nor one without it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-memory-metadata.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _new_memory(ctx, control)

    cards = {
        "card-crimson": ["red", "blue"],
        "card-rust": ["reddish", "green"],
        "card-moss": ["green"],
    }
    answer = _write_once_active(lambda: data.batch_create_memory_records(
        memoryId=memory_id, records=[_entry(k, PALETTE_NS, v) for k, v in cards.items()]))
    assert answer["failedRecords"] == [], f"swatch entries failed: {answer['failedRecords']!r}"
    ids = {r["requestIdentifier"]: r["memoryRecordId"] for r in answer["successfulRecords"]}
    assert sorted(ids) == sorted(cards), f"successfulRecords requestIdentifiers {sorted(ids)!r}"

    stop = time.monotonic() + 120.0
    while set(_ids_in(data, memory_id, PALETTE_NS)) != set(ids.values()):
        assert time.monotonic() < stop, "the three swatch records are not all listed after 120s"
        time.sleep(2.0)

    expected = {
        "red": {ids["card-crimson"]},
        "green": {ids["card-rust"], ids["card-moss"]},
        "blue": {ids["card-crimson"]},
        "reddish": {ids["card-rust"]},
    }
    names = {v: k for k, v in ids.items()}

    def _shown(found: set[str]) -> list[str]:
        return sorted(names.get(i, "foreign") for i in found)

    started = time.monotonic()
    for member, want in expected.items():
        stop = time.monotonic() + 120.0
        while (got := _matching(data, memory_id, member)) != want:
            assert time.monotonic() < stop, (
                f"CONTAINS {member!r} returns {_shown(got)!r}, expected {_shown(want)!r}"
            )
            time.sleep(2.0)
    converged_after = time.monotonic() - started

    # The prefix of an indexed member stays unmatched for three times the filter's measured
    # convergence, each read paired with the full member it prefixes still matching.
    window = max(10.0, 3.0 * converged_after)
    stop = time.monotonic() + window
    reads = 0
    while reads < 3 or time.monotonic() < stop:
        twin = _matching(data, memory_id, "reddish")
        assert twin == {ids["card-rust"]}, (
            f"CONTAINS 'reddish' returns {_shown(twin)!r}, expected ['card-rust']"
        )
        prefix = _matching(data, memory_id, "redd")
        assert prefix == set(), f"CONTAINS 'redd' returns {_shown(prefix)!r}, expected []"
        reads += 1
        time.sleep(max(2.0, window / 5.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
