"""agentic-retrieve-stream-incomplete-memory-configuration-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-incomplete-memory-configuration-rejected"
GROUP = "event-stream"
SERVICES = ["bedrock-agent-runtime"]

_KB_ACTIVE_WAIT_S = 300
_KB_GONE_WAIT_S = 400
_QUESTION = "Which warehouse ships orders placed on weekends?"
_MEMORY_ID = "absentMemory-9f8e7d6c5b"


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A memoryConfiguration naming a memory but neither a session binding nor long-term
    retrieval configs is refused with a 400 before any stream opens, on a serving knowledge base."""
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


    def _refusal(extra: dict) -> tuple[int, str, str]:
        try:
            runtime.agentic_retrieve_stream(**{**request, **extra})
        except ClientError as exc:
            err = exc.response["Error"]
            return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
        raise AssertionError(f"the request {extra!r} was accepted")

    # Control: the same request without memory streams to a single final result.
    events, error = _first_read(runtime, request)
    kinds = [k for k, _ in events]
    assert error is None and kinds and kinds[-1] == "result" and kinds.count("result") == 1, (
        f"the memory-free control stream gave kinds {kinds!r} and error {error!r}"
    )

    status, code, message = _refusal({"memoryConfiguration": {"memoryId": _MEMORY_ID}})
    assert (status, code) == (400, "ValidationException"), (
        f"a memory naming neither use answered {status} {code}: {message!r}"
    )
    assert message == (
        "memoryConfiguration must include at least one of sessionBinding (short-term memory) "
        "or retrievalConfigs (long-term memory)."
    ), f"the incomplete memoryConfiguration was refused with message {message!r}"

    # Refused synchronously, so no stream opened and the knowledge base still serves.
    events, error = _read_stream(runtime, request)
    kinds = [k for k, _ in events]
    assert error is None and kinds and kinds[-1] == "result", (
        f"after the refusal the control stream gave kinds {kinds!r} and error {error!r}"
    )
    assert _status(agent, kb_id) == "ACTIVE", "the knowledge base left ACTIVE after a refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
