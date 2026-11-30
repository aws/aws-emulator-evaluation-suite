"""agentic-retrieve-stream-response-events-spell-the-result-answer."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-response-events-spell-the-result-answer"
GROUP = "event-stream"
SERVICES = ["bedrock-agent-runtime"]

_KB_ACTIVE_WAIT_S = 300
_KB_GONE_WAIT_S = 400
_QUESTION = "Which warehouse ships orders placed on weekends?"


def _unless_missing(undo, *codes: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _make_kb_role(ctx, iam) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-akb-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    return name, arn


def _make_managed_kb(ctx, agent, role_arn: str) -> str:
    """Create a managed knowledge base, retrying while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-akb-"),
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
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _status(agent, kb_id: str) -> str | None:
    try:
        return agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_status(agent, kb_id: str, until, budget_s: float) -> str | None:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = _status(agent, kb_id)
        if until(status):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"knowledge base still {status!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_kb(agent, kb_id: str) -> None:
    _unless_missing(
        lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"
    )()
    _wait_status(agent, kb_id, lambda s: s is None, _KB_GONE_WAIT_S)


def _read_stream(runtime, request: dict) -> tuple[list[tuple[str, dict]], tuple[str, str] | None]:
    """Every event the stream delivered, and the (code, message) of an error event that ended it."""
    stream = runtime.agentic_retrieve_stream(**request)["stream"]
    events: list[tuple[str, dict]] = []
    try:
        for event in stream:
            (kind, body), = event.items()
            events.append((kind, body))
    except ClientError as exc:
        err = exc.response["Error"]
        return events, (err.get("Code"), err.get("Message"))
    return events, None


_ROLE_NOT_YET_ASSUMABLE = (
    "Bedrock was unable to assume the specified role. Provide necessary permissions to Bedrock "
    "and retry the request."
)


def _first_read(runtime, request: dict):
    """The first stream read, repeated while Bedrock cannot yet assume the newly created role."""
    pause = 2.0
    for attempt in range(8):
        events, error = _read_stream(runtime, request)
        if error != ("dependencyFailedException", _ROLE_NOT_YET_ASSUMABLE) or attempt == 7:
            return events, error
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """With generateResponse on, the responseEvent texts concatenate to the final result's answer;
    with it off, the same question streams no responseEvent and the result has no answer."""
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_name, role_arn = _make_kb_role(ctx, iam)
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    kb_id = _make_managed_kb(ctx, agent, role_arn)
    ctx.on_cleanup(lambda: _delete_kb(agent, kb_id))
    ready = _wait_status(agent, kb_id, lambda s: s != "CREATING", _KB_ACTIVE_WAIT_S)
    assert ready == "ACTIVE", f"managed knowledge base settled in {ready!r}, expected 'ACTIVE'"

    request = {
        "messages": [{"role": "user", "content": {"text": _QUESTION}}],
        "retrievers": [{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        "agenticRetrieveConfiguration": {"foundationModelType": "MANAGED"},
        "generateResponse": False,
    }

    on_events, error = _first_read(runtime, {**request, "generateResponse": True})
    kinds = [k for k, _ in on_events]
    assert error is None, f"the answering stream ended on an error event {error!r}"
    assert kinds and kinds[-1] == "result" and kinds.count("result") == 1, (
        f"the answering stream must end on exactly one result event; kinds were {kinds!r}"
    )
    pieces = [body["text"] for kind, body in on_events if kind == "responseEvent"]
    assert pieces, f"generateResponse=True streamed no responseEvent; kinds were {kinds!r}"
    generated = on_events[-1][1].get("generatedResponse")
    assert generated is not None, f"the result event carried no generatedResponse: {on_events[-1][1]!r}"
    answer = generated["answer"]
    assert answer.strip(), f"the generated answer is blank: {answer!r}"
    assert "".join(pieces) == answer, (
        f"{len(pieces)} responseEvent text(s) joined to {''.join(pieces)!r}, "
        f"but the result answer is {answer!r}"
    )
    first_text = kinds.index("responseEvent")
    assert "traceEvent" in kinds[:first_text], (
        f"no trace event preceded the first answer text; kinds were {kinds!r}"
    )

    off_events, error = _read_stream(runtime, request)
    kinds = [k for k, _ in off_events]
    assert error is None and kinds and kinds[-1] == "result", (
        f"the retrieval-only stream gave kinds {kinds!r} and error {error!r}"
    )
    assert "responseEvent" not in kinds, (
        f"generateResponse=False still streamed answer text: {kinds!r}"
    )
    assert "generatedResponse" not in off_events[-1][1], (
        f"generateResponse=False still returned an answer: {off_events[-1][1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
