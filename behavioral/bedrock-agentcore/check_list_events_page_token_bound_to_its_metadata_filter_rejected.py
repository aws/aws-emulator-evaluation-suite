"""list-events-page-token-bound-to-its-metadata-filter-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-page-token-bound-to-its-metadata-filter-rejected"
GROUP = "memory-events"
SERVICES = ["bedrock-agentcore"]

_SETTLING = ("CREATING", "UPDATING", "DELETING")


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {len(answer['events'])} events")


def _retire_memory(control, memory_id, budget_s=600.0):
    """Delete the memory once it leaves a settling status, then wait until reads say not found."""
    stop = time.monotonic() + budget_s
    note = None
    while time.monotonic() < stop:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state not in _SETTLING:
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                if err.response["Error"]["Code"] not in ("ConflictException", "ValidationException"):
                    raise
                note = err.response["Error"]["Code"]
        time.sleep(2.0)
    raise AssertionError(f"memory still readable after {budget_s}s of teardown (last refusal {note!r})")


def _active_memory(ctx, control):
    name = "sim2real" + ctx.unique_name("lev").replace("-", "_")[:40]
    made = control.create_memory(name=name, eventExpiryDuration=7, tags={"sim2real": CHECK})["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(lambda m=memory_id: _retire_memory(control, m))
    state = made["status"]
    stop = time.monotonic() + _budget_s(ctx, 600.0, 120.0)
    while state == "CREATING" and time.monotonic() < stop:
        time.sleep(2.0)
        state = control.get_memory(memoryId=memory_id)["memory"]["status"]
    assert state == "ACTIVE", f"memory settled in status {state!r}, expected 'ACTIVE'"
    return memory_id


def _write_event(data, memory_id, actor, session, text, tier):
    """CreateEvent, retried while a just-ACTIVE memory still refuses data-plane writes."""
    for attempt in range(8):
        try:
            return data.create_event(
                memoryId=memory_id, actorId=actor, sessionId=session,
                eventTimestamp=dt.datetime.now(dt.timezone.utc),
                payload=[{"conversational": {"content": {"text": text}, "role": "USER"}}],
                metadata={"tier": {"stringValue": tier}},
            )["event"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ListEvents page token is bound to the metadata filter it was issued under: resuming with
    that filter pages on to the remaining match, resuming with a different filter is refused.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)
    actor, session = "sim2real-actor", "sim2real-session"

    first = _write_event(data, memory_id, actor, session, "first note", "gold")["eventId"]
    second = _write_event(data, memory_id, actor, session, "second note", "gold")["eventId"]
    _write_event(data, memory_id, actor, session, "third note", "silver")

    where = dict(memoryId=memory_id, actorId=actor, sessionId=session)
    gold = {"eventMetadata": [{"left": {"metadataKey": "tier"}, "operator": "EQUALS_TO",
                               "right": {"metadataValue": {"stringValue": "gold"}}}]}
    tier_set = {"eventMetadata": [{"left": {"metadataKey": "tier"}, "operator": "EXISTS"}]}

    # The events may be listed late; wait until the unpaged gold listing shows both.
    wanted = {first, second}
    stop = time.monotonic() + _budget_s(ctx, 120.0, 60.0)
    while not wanted <= {e["eventId"] for e in data.list_events(**where, filter=gold)["events"]}:
        if time.monotonic() >= stop:
            raise AssertionError("the two gold events never both appeared in the filtered listing")
        time.sleep(2.0)

    page_one = data.list_events(**where, filter=gold, maxResults=1)
    token = page_one.get("nextToken")
    assert token, "a one-item gold page over two gold events carried no nextToken"

    got = _refusal(lambda: data.list_events(**where, filter=tier_set, maxResults=1, nextToken=token))
    want = ("ValidationException",
            "Initial metadata filter in the token does not match provided metadata filter")
    assert got == want, f"resuming the gold page under another filter answered {got!r}, expected {want!r}"

    # A filtered page can be empty yet carry a token, so the pages are followed to the end.
    seen = list(page_one["events"])
    stop = time.monotonic() + _budget_s(ctx, 120.0, 60.0)
    while token:
        if time.monotonic() >= stop:
            raise AssertionError("the gold pages did not reach an end before the deadline")
        page = data.list_events(**where, filter=gold, maxResults=1, nextToken=token)
        seen.extend(page["events"])
        token = page.get("nextToken")
    ids = sorted(e["eventId"] for e in seen)
    assert ids == sorted([first, second]), (
        f"resuming under the same filter yielded {len(ids)} events; gold events matched: "
        f"{ids == sorted([first, second])}"
    )
    tiers = [e["metadata"]["tier"] for e in seen]
    assert tiers == [{"stringValue": "gold"}] * 2, f"the gold pages carried tiers {tiers!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
