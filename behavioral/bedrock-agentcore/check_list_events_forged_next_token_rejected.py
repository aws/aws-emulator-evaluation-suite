"""list-events-forged-next-token-rejected."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-forged-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_EVENT_ID = re.compile(r"[0-9]+#[a-fA-F0-9]+")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises naming its result."""
    try:
        outcome = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _memory_status(control, memory_id):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_memory(control, memory_id, budget_s=300.0):
    """Delete once the memory leaves CREATING, then wait until GetMemory no longer finds it."""
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        status = _memory_status(control, memory_id)
        if status == "GONE":
            return
        if not asked and status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as err:
                if err.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {status!r} after {budget_s:.0f}s of teardown")
        time.sleep(2)


def _active_memory(ctx, control):
    name = "sim2realevpg" + ctx.unique_name("").replace("-", "")[:20]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda: _drop_memory(control, memory_id))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned a {len(memory_id)}-char id"
    deadline = time.monotonic() + 240
    while True:
        status = _memory_status(control, memory_id)
        if status == "ACTIVE":
            break
        assert status == "CREATING", f"the new memory reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "the new memory stayed CREATING for 240s"
        time.sleep(2)
    return memory_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListEvents refuses a nextToken it never issued with ValidationException, while the token it
    issued over a session of two events resumes on the event the first page left out.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _active_memory(ctx, control)

    actor = "reader" + ctx.unique_name("").replace("-", "")[:16]
    session = "chat" + actor[-10:]
    start = _dt.datetime.now(_dt.timezone.utc)
    written = set()
    for offset, text in enumerate(("opening line", "closing line")):
        event = data.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session,
            eventTimestamp=start + _dt.timedelta(seconds=offset),
            payload=[{"conversational": {"content": {"text": text}, "role": "USER"}}],
        )["event"]
        assert _EVENT_ID.fullmatch(event["eventId"]), (
            f"CreateEvent returned an event id of {len(event['eventId'])} chars not <digits>#<hex>"
        )
        written.add(event["eventId"])

    def page(**extra):
        return data.list_events(memoryId=memory_id, actorId=actor, sessionId=session,
                                includePayloads=False, **extra)

    deadline = time.monotonic() + 60
    while True:
        listed = {e["eventId"] for e in page(maxResults=100)["events"]}
        if listed == written:
            break
        assert time.monotonic() < deadline, f"ListEvents showed {len(listed)} of 2 events"
        time.sleep(2)

    first = page(maxResults=1)
    head = [e["eventId"] for e in first["events"]]
    assert len(head) == 1 and head[0] in written, f"a one-item page held {head!r}"
    token = first.get("nextToken")
    assert token, "a one-item page over two events returned no nextToken"

    resumed = page(maxResults=1, nextToken=token)
    rest = [e["eventId"] for e in resumed["events"]]
    assert rest == sorted(written - set(head)), (
        f"the issued token resumed on {rest!r}, expected the other event after {head!r}"
    )
    assert resumed.get("nextToken") is None, "the page holding the last event still had a nextToken"

    forged = "sim2real" + "B" * 24
    expected = ("ValidationException", "Invalid next token.")
    got = _refusal(lambda: page(maxResults=1, nextToken=forged))
    assert got == expected, f"a nextToken ListEvents never issued gave {got!r}, not {expected!r}"

    resumed = page(maxResults=1, nextToken=token)
    again = [e["eventId"] for e in resumed["events"]]
    assert again == rest, f"after the refusal the issued token resumed on {again!r}, not {rest!r}"
    assert resumed.get("nextToken") is None, "after the refusal the last page still had a nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
