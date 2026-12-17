"""semantic-strategy-extracts-conversation-fact-into-its-own-actor-namespace."""

from __future__ import annotations

import datetime as _dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "semantic-strategy-extracts-conversation-fact-into-its-own-actor-namespace"
GROUP = "server-side"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control"]

_QUERY = "what colour does the user like"


def _dialogue(colour):
    """A four-turn conversation in which only the user states the colour."""
    return [
        ("USER", "Hello, I am about to repaint the walls of my study this weekend."),
        ("ASSISTANT", "That sounds like a nice project. Have you picked a colour yet?"),
        ("USER", f"Yes. My favourite colour is {colour}, so the study is going to be {colour}."),
        ("ASSISTANT", "Good choice, I will keep that in mind for the shopping list."),
    ]


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A semantic strategy turns each actor's four-turn CreateEvent conversation into a record in
    that actor's namespace that RetrieveMemoryRecords finds (teal, amber); neither actor's
    namespace holds the other's fact, and an actor with no events gets no records.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-retrieve-records.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id, strategy_id = _active_memory(ctx, control)

    run_key = uuid.uuid4().hex[:12]
    actors = {"teal": f"sim2real-teal-{run_key}", "amber": f"sim2real-amber-{run_key}"}
    silent = f"sim2real-silent-{run_key}"

    def namespace(actor):
        return f"/strategies/{strategy_id}/actors/{actor}/"

    start = _dt.datetime.now(_dt.timezone.utc)
    for colour, actor in actors.items():
        payload = [
            {"conversational": {"role": role, "content": {"text": text}}}
            for role, text in _dialogue(colour)
        ]
        event = data.create_event(
            memoryId=memory_id,
            actorId=actor,
            sessionId=f"sim2real-room-{colour}-{run_key}",
            eventTimestamp=start,
            payload=payload,
        )["event"]
        assert event["actorId"] == actor, f"CreateEvent stored actor {event['actorId']!r}"

    for colour, actor in actors.items():
        _poll_records(
            ctx,
            data,
            memory_id,
            strategy_id,
            namespace(actor),
            lambda recs, c=colour: any(c in _text(r) for r in recs),
            what=f"a record containing {colour!r} under {namespace(actor)}",
            cap_s=300.0,
        )

    # Isolation is graded on reads taken after both extractions have landed, not on the polls.
    for colour, actor in actors.items():
        other = "amber" if colour == "teal" else "teal"
        ns = namespace(actor)
        records = _retrieve(data, memory_id, strategy_id, ns)
        assert any(colour in _text(r) for r in records), (
            f"the {colour} record is gone from {ns!r} on a later read: {[_text(r) for r in records]!r}"
        )
        for rec in records:
            assert ns in rec["namespaces"], (
                f"record retrieved from {ns!r} lists namespaces {rec['namespaces']!r}"
            )
            assert rec["memoryStrategyId"] == strategy_id, (
                f"record names strategy {rec['memoryStrategyId']!r}, expected {strategy_id!r}"
            )
        leaked = [_text(r) for r in records if other in _text(r)]
        assert not leaked, f"the {colour} actor's namespace holds the {other} fact: {leaked!r}"
        # A derived fact is neither a stored turn nor carries what only the assistant said.
        turns = {text.lower().strip() for _, text in _dialogue(colour)}
        copied = [_text(r) for r in records if _text(r).strip() in turns]
        assert not copied, (
            f"the {colour} actor's records copy conversation turns verbatim: {copied!r}"
        )
        assistant_only = [_text(r) for r in records if "shopping list" in _text(r)]
        assert not assistant_only, (
            f"the {colour} actor's records carry assistant-only words: {assistant_only!r}"
        )

    stray = _retrieve(data, memory_id, strategy_id, namespace(silent))
    assert stray == [], (
        f"an actor that wrote no events got {len(stray)} record(s): {[_text(r) for r in stray]!r}"
    )


def _text(record):
    return record["content"]["text"].lower()


def _retrieve(data, memory_id, strategy_id, ns):
    """Every record RetrieveMemoryRecords returns for the colour query in one namespace."""
    records, token = [], None
    while True:
        kwargs = {
            "memoryId": memory_id,
            "namespace": ns,
            "searchCriteria": {"searchQuery": _QUERY, "memoryStrategyId": strategy_id, "topK": 10},
        }
        if token:
            kwargs["nextToken"] = token
        page = data.retrieve_memory_records(**kwargs)
        records.extend(page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return records


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_records(ctx, data, memory_id, strategy_id, ns, done, *, what, cap_s):
    """Retrieve until ``done(records)``; extraction runs asynchronously after CreateEvent."""
    budget_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        records = _retrieve(data, memory_id, strategy_id, ns)
        if done(records):
            return records
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended before {what} appeared")
            raise AssertionError(
                f"no {what} after {budget_s:.0f}s; retrieved {[_text(r) for r in records]!r}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _active_memory(ctx, control):
    """An ACTIVE memory with one built-in semantic strategy; returns its id and the strategy id."""
    name = ("sim2real_colour_" + uuid.uuid4().hex)[:48]
    memory = control.create_memory(
        name=name,
        eventExpiryDuration=7,
        memoryStrategies=[
            {
                "semanticMemoryStrategy": {
                    "name": "colour_facts",
                    "namespaceTemplates": ["/strategies/{memoryStrategyId}/actors/{actorId}/"],
                }
            }
        ],
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda: _delete_memory(ctx, control, memory_id))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"memory id is not the memory name plus a 10-character suffix: {len(memory_id)} chars"
    )

    budget_s = _budget_s(ctx, 300.0)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] != "CREATING":
            break
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError("run budget ended with the memory still CREATING")
            raise AssertionError(f"memory still CREATING after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    assert memory["status"] == "ACTIVE", (
        f"memory ended {memory['status']!r}: {memory.get('failureReason')!r}"
    )
    strategies = memory["strategies"]
    assert len(strategies) == 1, f"expected the one semantic strategy, got {strategies!r}"
    assert strategies[0]["type"] == "SEMANTIC", f"strategy type {strategies[0]['type']!r}"
    strategy_id = strategies[0]["strategyId"]
    assert re.fullmatch(r"colour_facts-[a-zA-Z0-9]{10}", strategy_id), (
        f"strategy id is not the strategy name plus a 10-character suffix: {len(strategy_id)} chars"
    )
    return memory_id, strategy_id


def _delete_memory(ctx, control, memory_id):
    """Delete once the memory has left CREATING, then wait until GetMemory answers not-found."""
    budget_s = _budget_s(ctx, 600.0)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    deleted = False
    while True:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended with the memory still {status!r}")
            raise AssertionError(f"memory still {status!r} {budget_s:.0f}s into its teardown")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
