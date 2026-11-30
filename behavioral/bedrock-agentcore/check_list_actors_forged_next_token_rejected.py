"""list-actors-forged-next-token-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-actors-forged-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListActors pages a memory's actors with the token it issued, and refuses a token it never
    issued with InvalidInputException, while the issued token keeps reading the next page.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _memory_ready(ctx, control)

    actors = {"actor-north", "actor-south"}
    for actor in sorted(actors):
        data.create_event(
            memoryId=memory_id, actorId=actor, sessionId="session-one",
            eventTimestamp=dt.datetime.now(dt.timezone.utc),
            payload=[{"conversational": {"content": {"text": f"hello from {actor}"}, "role": "USER"}}],
        )

    every = _poll(lambda: _all_actors(data, memory_id), lambda got: got == actors, what="actor listing")
    assert every == actors, f"expected actors {sorted(actors)!r}, got {sorted(every)!r}"

    first = data.list_actors(memoryId=memory_id, maxResults=1)
    first_ids = [a["actorId"] for a in first["actorSummaries"]]
    assert len(first_ids) == 1, f"maxResults=1 returned {first_ids!r}"
    token = first.get("nextToken")
    assert token, f"a first page of one of two actors carried no nextToken: {first!r}"

    code, message = _refusal(lambda: data.list_actors(
        memoryId=memory_id, maxResults=1, nextToken="sim2real-token-never-issued"))
    assert code == "InvalidInputException", f"a forged token answered {code!r}"
    assert message.startswith("Invalid ") and message.endswith(" next token"), (
        f"a forged token was refused with message {message!r}"
    )

    second = data.list_actors(memoryId=memory_id, maxResults=1, nextToken=token)
    second_ids = [a["actorId"] for a in second["actorSummaries"]]
    assert set(first_ids) | set(second_ids) == actors and not set(first_ids) & set(second_ids), (
        f"pages {first_ids!r} and {second_ids!r} do not partition {sorted(actors)!r}"
    )


def _all_actors(data, memory_id):
    """Every actor id across ListActors pages."""
    found, token = set(), None
    while True:
        kwargs = {"memoryId": memory_id}
        if token:
            kwargs["nextToken"] = token
        page = data.list_actors(**kwargs)
        found |= {a["actorId"] for a in page["actorSummaries"]}
        token = page.get("nextToken")
        if not token:
            return found


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _memory_ready(ctx, control):
    """A strategy-free memory of the check's own, deleted at cleanup, once it reads ACTIVE."""
    name = "sim2real_" + ctx.unique_name("a").replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"memory id of length {len(memory_id)} is not the memory name, a hyphen and ten alphanumerics"
    )
    _poll(lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
          lambda s: s == "ACTIVE", what="memory status", budget_s=_budget_s(ctx, 420))
    return memory_id


def _drop(control, memory_id):
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _poll(read, done, *, what, budget_s=60.0):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never converged in {budget_s:.0f}s; last {value!r}")
        time.sleep(2)
        value = read()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
