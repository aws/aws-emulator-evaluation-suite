"""list-sessions-unissued-next-token-rejected."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# Well-formed base64 that no ListSessions page ever handed out.
_NEVER_ISSUED = "bm90LWEtc2Vzc2lvbi1wYWdlLXRva2Vu"
_MEMORY_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")


def _code_and_message(call):
    """The refusal ``call`` meets, as (code, message); raises if the call goes through."""
    try:
        reply = call()
    except ClientError as err:
        error = err.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _until(read, ok, budget_s, what):
    """Poll ``read`` every 2 s until ``ok``; raise with the last value once ``budget_s`` passes."""
    end = time.monotonic() + budget_s
    value = read()
    while not ok(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(2)
        value = read()
    return value


def _status(control, memory_id):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _remove_memory(control, memory_id):
    """Wait out CREATING, delete, and wait until GetMemory answers not-found."""
    _until(lambda: _status(control, memory_id), lambda s: s != "CREATING", 300,
           "memory still creating at teardown")
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _status(control, memory_id), lambda s: s == "GONE", 300,
           "memory not deleted")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSessions pages an actor's sessions with the nextToken it issues, and refuses one it
    never issued with InvalidInputException; the issued token keeps paging afterwards.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_ListSessions.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    created = control.create_memory(
        name=ctx.unique_name("sim2real").replace("-", "_")[:48],
        eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(control, mid))
    assert _MEMORY_ID.match(memory_id), f"memory id {memory_id!r} does not match the model pattern"
    final = _until(lambda: _status(control, memory_id), lambda s: s in ("ACTIVE", "FAILED"),
                   300, "memory not ACTIVE")
    assert final == "ACTIVE", f"the memory settled at {final!r}, not 'ACTIVE'"

    actor = "session-owner"
    sessions = {"morning-chat", "evening-chat"}
    for sid in sorted(sessions):
        data.create_event(
            memoryId=memory_id, actorId=actor, sessionId=sid,
            eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
            payload=[{"conversational": {"content": {"text": f"hello from {sid}"},
                                         "role": "USER"}}],
        )

    def listed(**extra):
        return data.list_sessions(memoryId=memory_id, actorId=actor, **extra)

    _until(lambda: {s["sessionId"] for s in listed(maxResults=100)["sessionSummaries"]},
           lambda ids: ids == sessions, 60, "both sessions listed")

    page_one = listed(maxResults=1)
    assert len(page_one["sessionSummaries"]) == 1, (
        f"maxResults=1 gave {len(page_one['sessionSummaries'])} sessions"
    )
    token = page_one.get("nextToken")
    assert token, f"page one of two sessions had no nextToken: {page_one!r}"
    page_two = listed(maxResults=1, nextToken=token)
    paged = [s["sessionId"] for s in page_one["sessionSummaries"] + page_two["sessionSummaries"]]
    assert sorted(paged) == sorted(sessions), (
        f"two pages listed {paged!r}, expected each of {sorted(sessions)!r} once"
    )

    got = _code_and_message(lambda: listed(maxResults=1, nextToken=_NEVER_ISSUED))
    assert got == ("InvalidInputException", "Invalid next token"), (
        f"ListSessions with an unissued nextToken answered {got!r}, "
        "expected ('InvalidInputException', 'Invalid next token')"
    )

    replay = listed(maxResults=1, nextToken=token)
    assert [s["sessionId"] for s in replay["sessionSummaries"]] == [
        s["sessionId"] for s in page_two["sessionSummaries"]
    ], f"the issued token now lists {replay['sessionSummaries']!r}, before {page_two!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
