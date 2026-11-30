"""agentic-retrieve-stream-zero-iterations-skips-planning."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-zero-iterations-skips-planning"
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
    """maxAgentIteration=0 stops agentic retrieval before any planning step: its trace carries no
    Planning event, while the default iteration count plans at least once over the same data."""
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

    default_events, error = _first_read(runtime, request)
    kinds = [k for k, _ in default_events]
    assert error is None and kinds and kinds[-1] == "result", (
        f"the default-iteration stream gave kinds {kinds!r} and error {error!r}"
    )
    default_steps = [b["attributes"]["step"] for k, b in default_events if k == "traceEvent"]
    assert "Planning" in default_steps, (
        f"the default iteration count never planned; trace steps were {default_steps!r}"
    )

    capped = {
        **request,
        "agenticRetrieveConfiguration": {"foundationModelType": "MANAGED", "maxAgentIteration": 0},
    }
    zero_events, error = _read_stream(runtime, capped)
    kinds = [k for k, _ in zero_events]
    assert error is None, f"the zero-iteration stream ended on an error event {error!r}"
    assert kinds and kinds[-1] == "result" and kinds.count("result") == 1, (
        f"the zero-iteration stream must end on exactly one result event; kinds were {kinds!r}"
    )
    zero_steps = [b["attributes"]["step"] for k, b in zero_events if k == "traceEvent"]
    assert zero_steps, f"the zero-iteration stream carried no trace events: {kinds!r}"
    assert "Planning" not in zero_steps, (
        f"maxAgentIteration=0 still ran a planning step; trace steps were {zero_steps!r}"
    )
    assert zero_events[-1][1]["results"] == [], (
        f"an empty knowledge base returned results {zero_events[-1][1]['results']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
