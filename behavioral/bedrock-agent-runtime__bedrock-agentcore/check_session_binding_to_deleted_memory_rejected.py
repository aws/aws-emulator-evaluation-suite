"""session-binding-to-deleted-memory-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-binding-to-deleted-memory-rejected"
GROUP = "cross-service"
SERVICES = ["bedrock-agent-runtime", "bedrock-agentcore"]

_READY_WAIT_S = 360
_KB_DELETE_WAIT_S = 480
_MEMORY_DELETE_WAIT_S = 300
_OPENING = "I keep the spare office keys in the blue drawer."
_REPLY = "Noted: the spare office keys are in the blue drawer."
_QUESTION = "Where are the spare office keys kept?"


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
                name=ctx.unique_name("sim2real-xsvc-gone-"),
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A session binding restores from an ACTIVE memory; once that memory is deleted the same
    request is refused with a not-found ValidationException, and the knowledge base still answers.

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
        name=ctx.unique_name("sim2real_xsvc_gone_"), eventExpiryDuration=7,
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
    core.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session,
        eventTimestamp=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1),
        payload=[{"conversational": {"role": "USER", "content": {"text": _OPENING}}},
                 {"conversational": {"role": "ASSISTANT", "content": {"text": _REPLY}}}],
    )

    plain = {
        "messages": [{"role": "user", "content": {"text": _QUESTION}}],
        "retrievers": [{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        "agenticRetrieveConfiguration": {"foundationModelType": "MANAGED"},
        "generateResponse": False,
    }
    bound = {**plain, "memoryConfiguration": {
        "memoryId": memory_id,
        "sessionBinding": {"actorId": actor, "sessionId": session},
        "persistenceMode": "NONE",
    }}

    # Control: the ACTIVE memory restores the seeded turn.
    events, error = _stream_once_role_visible(runtime, bound)
    assert error is None, f"the bound stream on an ACTIVE memory ended with {error!r}"
    load = _history_load(events)
    assert (load["status"], load["message"]) == (
        "SUCCEEDED", "Restored 1 short-term memory event(s)"
    ), f"restore from the ACTIVE memory reported {load!r}"

    control.delete_memory(memoryId=memory_id)
    _poll(lambda: _memory_status(control, memory_id), lambda s: s is None,
          _MEMORY_DELETE_WAIT_S, "deleted memory")

    events, error = _stream(runtime, bound)
    if error is None:
        raise AssertionError(f"the deleted memory was accepted: {len(events)} events streamed")
    code, message = error
    assert (code, message) == (
        "ValidationException", f"Memory resource {memory_id} not found in account {ctx.account}"
    ), f"the request naming the deleted memory was refused with {code!r}: {message!r}"
    assert events == [], f"{len(events)} events streamed before the refusal"

    # The knowledge base itself still answers a request without memory.
    events, error = _stream(runtime, plain)
    kinds = [k for k, _ in events]
    assert error is None and kinds and kinds[-1] == "result", (
        f"the memory-free stream gave kinds {kinds!r} and error {error!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
