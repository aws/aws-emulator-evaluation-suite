"""session-restore-counts-user-and-assistant-turns."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-restore-counts-user-and-assistant-turns"
GROUP = "cross-service"
SERVICES = ["bedrock-agent-runtime", "bedrock-agentcore"]

_READY_WAIT_S = 360
_KB_DELETE_WAIT_S = 480
_MEMORY_DELETE_WAIT_S = 300
_EVENTS_VISIBLE_S = 60
_QUESTION = "Which locker number did I pick for the bicycle?"
_TURNS = [
    ("I would like to rent a bicycle locker near the north gate.", "Locker 14 at the north gate is free."),
    ("Please reserve locker 14 for the whole of next month.", "Locker 14 is reserved for next month."),
]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _kb_status(agent, kb_id: str) -> str | None:
    try:
        return agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _memory_status(control, memory_id: str) -> str | None:
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _create_kb(ctx, agent, role_arn: str) -> str:
    """A managed knowledge base, retried while the fresh service role is not yet visible."""
    pause = 2.0
    for attempt in range(8):
        try:
            return agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-xsvc-restore-"),
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "MANAGED",
                    "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    raise AssertionError("knowledge base creation never returned")


def _drop_kb(agent, kb_id: str) -> None:
    _teardown(lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id),
              "ResourceNotFoundException")()
    _poll(lambda: _kb_status(agent, kb_id), lambda s: s is None, _KB_DELETE_WAIT_S,
          "deleted knowledge base")


def _drop_memory(control, memory_id: str) -> None:
    _teardown(lambda: control.delete_memory(memoryId=memory_id), "ResourceNotFoundException")()
    _poll(lambda: _memory_status(control, memory_id), lambda s: s is None,
          _MEMORY_DELETE_WAIT_S, "deleted memory")


def _stream(runtime, request: dict) -> tuple[list[tuple[str, dict]], tuple[str, str] | None]:
    """Each (kind, body) the stream delivered, and the (code, message) of an error ending it."""
    events: list[tuple[str, dict]] = []
    try:
        for event in runtime.agentic_retrieve_stream(**request)["stream"]:
            (kind, body), = event.items()
            events.append((kind, body))
    except ClientError as exc:
        err = exc.response["Error"]
        return events, (err.get("Code"), err.get("Message"))
    return events, None


_ROLE_PENDING = (
    "Bedrock was unable to assume the specified role. Provide necessary permissions to Bedrock "
    "and retry the request."
)


def _stream_once_role_visible(runtime, request: dict):
    """The stream, read again while Bedrock cannot yet assume the knowledge base's new role."""
    pause = 2.0
    for attempt in range(8):
        events, error = _stream(runtime, request)
        if error != ("dependencyFailedException", _ROLE_PENDING) or attempt == 7:
            return events, error
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("the stream never answered")


def _history_load(events: list[tuple[str, dict]]) -> dict:
    """The terminal SessionHistoryLoad trace attributes of one stream."""
    loads = [
        body["attributes"] for kind, body in events
        if kind == "traceEvent" and body["attributes"]["step"] == "SessionHistoryLoad"
        and body["attributes"]["status"] != "IN_PROGRESS"
    ]
    assert len(loads) == 1, f"expected one finished SessionHistoryLoad trace, got {loads!r}"
    return loads[0]


def _restored_counts(load: dict) -> tuple[object, object]:
    meta = load["retrievalResponse"][0]["metadata"]
    return meta["_memory_event_count"], meta["_memory_message_count"]


def _session_events(core, memory_id: str, actor: str, session: str) -> list[dict]:
    pages = core.get_paginator("list_events").paginate(
        memoryId=memory_id, actorId=actor, sessionId=session, includePayloads=True
    )
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Binding a retrieval to a memory session counts every USER and ASSISTANT message written to it,
    a never-written session restores none, and an answered turn under persistenceMode NONE leaves
    the session unchanged while the same turn under DEFAULT on a twin session is written.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-agentic-retrieve.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    control = ctx.client("bedrock-agentcore-control")
    core = ctx.client("bedrock-agentcore")

    role_name = ctx.unique_name("sim2real-xsvc-kbrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    kb_id = _create_kb(ctx, agent, role_arn)
    ctx.on_cleanup(lambda: _drop_kb(agent, kb_id), holds_earlier=True)

    memory_id = control.create_memory(
        name=ctx.unique_name("sim2real_xsvc_restore_"), eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda: _drop_memory(control, memory_id))

    kb_state = _poll(lambda: _kb_status(agent, kb_id), lambda s: s != "CREATING",
                     _READY_WAIT_S, "knowledge base")
    assert kb_state == "ACTIVE", f"knowledge base settled in {kb_state!r}, expected 'ACTIVE'"
    mem_state = _poll(lambda: _memory_status(control, memory_id), lambda s: s != "CREATING",
                      _READY_WAIT_S, "memory")
    assert mem_state == "ACTIVE", f"memory settled in {mem_state!r}, expected 'ACTIVE'"

    actor = ctx.unique_name("sim2real-actor-")
    session = ctx.unique_name("sim2real-session-")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    seed_ids = set()
    for i, (said, answered) in enumerate(_TURNS):
        seed_ids.add(core.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session,
            eventTimestamp=start + datetime.timedelta(seconds=i),
            payload=[
                {"conversational": {"role": "USER", "content": {"text": said}}},
                {"conversational": {"role": "ASSISTANT", "content": {"text": answered}}},
            ],
        )["event"]["eventId"])
    seeded = _poll(lambda: {e["eventId"] for e in _session_events(core, memory_id, actor, session)},
                   lambda ids: seed_ids <= ids, _EVENTS_VISIBLE_S, "seeded session event ids")
    assert seeded == seed_ids, (
        f"the seeded session lists {len(seeded)} events, {len(seed_ids)} were written"
    )

    def bound(session_id: str, mode: str = "NONE", generate: bool = False) -> dict:
        return {
            "messages": [{"role": "user", "content": {"text": _QUESTION}}],
            "retrievers": [{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
            "agenticRetrieveConfiguration": {"foundationModelType": "MANAGED"},
            "generateResponse": generate,
            "memoryConfiguration": {
                "memoryId": memory_id,
                "sessionBinding": {"actorId": actor, "sessionId": session_id},
                "persistenceMode": mode,
            },
        }

    events, error = _stream_once_role_visible(runtime, bound(session))
    kinds = [k for k, _ in events]
    assert error is None and kinds and kinds[-1] == "result", (
        f"the bound stream gave kinds {kinds!r} and error {error!r}"
    )
    load = _history_load(events)
    assert load["status"] == "SUCCEEDED", f"session restore reported {load!r}"
    assert load["message"] == f"Restored {len(_TURNS)} short-term memory event(s)", (
        f"session restore said {load['message']!r}"
    )
    assert _restored_counts(load) == (len(_TURNS), 2 * len(_TURNS)), (
        f"restore counted (events, messages) {_restored_counts(load)!r} for "
        f"{len(_TURNS)} two-message events"
    )

    # A session nobody wrote restores nothing.
    events, error = _stream(runtime, bound(ctx.unique_name("sim2real-session-")))
    assert error is None, f"the unwritten-session stream ended with {error!r}"
    empty = _history_load(events)
    assert (empty["status"], empty["message"]) == (
        "SUCCEEDED", "Restored 0 short-term memory event(s)"
    ), f"an unwritten session restored {empty!r}"

    # The same answered turn on the seeded session under NONE, and on a twin under DEFAULT.
    twin = ctx.unique_name("sim2real-session-")
    for session_id, mode in ((session, "NONE"), (twin, "DEFAULT")):
        events, error = _stream(runtime, bound(session_id, mode, generate=True))
        kinds = [k for k, _ in events]
        assert error is None and kinds and kinds[-1] == "result", (
            f"the answered {mode} stream gave kinds {kinds!r} and error {error!r}"
        )

    # Control: DEFAULT writes the asked question into the twin session.
    written = _poll(lambda: _session_events(core, memory_id, actor, twin), lambda evs: evs,
                    _EVENTS_VISIBLE_S, "the DEFAULT twin session")
    asked = [
        (p["conversational"]["role"], p["conversational"]["content"]["text"])
        for e in written for p in e["payload"] if p["conversational"]["role"] == "USER"
    ]
    assert len(written) == 1 and asked == [("USER", _QUESTION)], (
        f"the DEFAULT twin holds {len(written)} events with user messages {asked!r}"
    )

    # Once the twin's write is visible, the NONE session still holds exactly its seeded events.
    after = {e["eventId"] for e in _session_events(core, memory_id, actor, session)}
    assert after == seed_ids, (
        f"the session changed under persistenceMode NONE: {len(after)} events, "
        f"{len(seed_ids)} seeded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
