"""list-actors-unissued-next-token-rejected."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-actors-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_GONE = "ResourceNotFoundException"
# Shaped like an opaque continuation value, but never handed out by the service.
_FORGED_TOKEN = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo"


def _poll(read, done, *, budget_s, what):
    """Re-read until ``done`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached after {budget_s:.0f}s, last {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _status(control, memory_id):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return None
        raise


def _remove(control, memory_id):
    """Delete once the memory is settled, then wait for its read to answer not-found."""
    _poll(lambda: _status(control, memory_id), lambda s: s not in ("CREATING", "UPDATING"),
          budget_s=300, what="memory settle before delete")
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    _poll(lambda: _status(control, memory_id), lambda s: s is None,
          budget_s=300, what="memory gone")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListActors follows a nextToken it issued to the next actor, and refuses one it never
    issued with InvalidInputException, leaving the actor listing unchanged.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_name = "sim2real_" + ctx.unique_name("").replace("-", "")
    memory_id = control.create_memory(
        name=memory_name, eventExpiryDuration=3, tags={"sim2real": CHECK},
    )["memory"]["id"]
    assert re.fullmatch(re.escape(memory_name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"CreateMemory answered a {len(memory_id)}-character id, expected the memory name "
        "followed by a hyphen and 10 letters or digits"
    )
    ctx.on_cleanup(lambda mid=memory_id: _remove(control, mid))
    state = _poll(lambda: _status(control, memory_id), lambda s: s != "CREATING",
                  budget_s=300, what="memory activation")
    assert state == "ACTIVE", f"the memory settled in {state!r}, expected 'ACTIVE'"

    tail = ctx.unique_name("").replace("-", "")
    actors = sorted([f"alpha{tail}", f"beta{tail}"])
    for actor in actors:
        data.create_event(
            memoryId=memory_id, actorId=actor, sessionId=f"s{tail}",
            eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
            payload=[{"conversational": {"content": {"text": "hello"}, "role": "USER"}}],
        )

    def listed():
        return sorted(a["actorId"] for a in
                      data.list_actors(memoryId=memory_id, maxResults=100)["actorSummaries"])

    seen = _poll(listed, lambda ids: ids == actors, budget_s=60, what="both actors listed")

    first = data.list_actors(memoryId=memory_id, maxResults=1)
    issued = first.get("nextToken")
    assert len(first["actorSummaries"]) == 1 and issued, (
        f"maxResults=1 over two actors gave {first['actorSummaries']!r} and nextToken "
        f"{'present' if issued else 'absent'}, expected one actor and a token"
    )
    second = data.list_actors(memoryId=memory_id, maxResults=1, nextToken=issued)
    followed = sorted([first["actorSummaries"][0]["actorId"]]
                      + [a["actorId"] for a in second["actorSummaries"]])
    assert followed == actors, (
        f"the issued token led to {followed!r} across two pages, expected {actors!r}"
    )

    got = _refusal(lambda: data.list_actors(
        memoryId=memory_id, maxResults=1, nextToken=_FORGED_TOKEN))
    assert got == ("InvalidInputException", "Invalid next token"), (
        f"ListActors with a nextToken it never issued answered {got!r}"
    )

    assert listed() == seen, f"after the refused page ListActors returned {listed()!r}, not {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
