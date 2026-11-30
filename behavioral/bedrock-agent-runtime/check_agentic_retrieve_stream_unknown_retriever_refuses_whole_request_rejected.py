"""agentic-retrieve-stream-unknown-retriever-refuses-whole-request-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-unknown-retriever-refuses-whole-request-rejected"
GROUP = "agentic-retrieval"
SERVICES = ["bedrock-agent-runtime"]

# A well-formed knowledge base id (alphanumeric, at most 10) that no account ever creates.
_ABSENT_KB = "S2RABSENT9"
_QUESTION = "What is the north pier harbour beacon colour code?"
# A managed knowledge base takes many minutes to finish deleting; its role must outlive it.
_KB_GONE_BUDGET_S = 1500.0


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the time the check has left less ``reserve_s``, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await(read, accept, *, budget_s: float, what: str):
    """Poll ``read`` every 2 s until ``accept`` holds; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _service_role(ctx) -> str:
    """A role Bedrock assumes for a managed knowledge base; the service owns storage and embedding."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arkb-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _gone_kb(agent, kb_id: str) -> bool:
    try:
        agent.get_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _retire_kb(ctx, agent, kb_id: str) -> None:
    """Delete the knowledge base and wait until it is gone, so the role it uses outlives it."""
    _teardown(lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")()
    _await(
        lambda: _gone_kb(agent, kb_id),
        bool,
        budget_s=_budget(ctx, _KB_GONE_BUDGET_S, 20.0),
        what="knowledge base deletion",
    )


def _managed_kb_with_fact(ctx, role_arn: str, fact: str) -> tuple[str, str]:
    """A managed knowledge base holding one inline text document, indexed."""
    agent = ctx.client("bedrock-agent")
    kb_id = None
    for attempt in range(8):
        try:
            kb_id = agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-arkb-"),
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "MANAGED",
                    "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            # A just-created role is refused as unassumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda k=kb_id: _retire_kb(ctx, agent, k))
    _await(
        lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        budget_s=180,
        what="knowledge base ACTIVE",
    )
    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-ards-"),
        dataSourceConfiguration={
            "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
            "managedKnowledgeBaseConnectorConfiguration": {
                "connectorParameters": {"type": "CUSTOM", "version": "1", "aclEnabled": False}
            },
        },
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=kb_id, d=ds_id: agent.delete_data_source(knowledgeBaseId=k, dataSourceId=d),
            "ResourceNotFoundException",
        )
    )
    _await(
        lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"],
        lambda s: s == "AVAILABLE",
        budget_s=120,
        what="data source AVAILABLE",
    )
    doc_id = ctx.unique_name("sim2real-ardoc-")
    agent.ingest_knowledge_base_documents(
        knowledgeBaseId=kb_id,
        dataSourceId=ds_id,
        documents=[
            {
                "content": {
                    "dataSourceType": "CUSTOM",
                    "custom": {
                        "customDocumentIdentifier": {"id": doc_id},
                        "sourceType": "IN_LINE",
                        "inlineContent": {"type": "TEXT", "textContent": {"data": fact}},
                    },
                }
            }
        ],
    )

    def _doc_status():
        rows = agent.get_knowledge_base_documents(
            knowledgeBaseId=kb_id,
            dataSourceId=ds_id,
            documentIdentifiers=[{"dataSourceType": "CUSTOM", "custom": {"id": doc_id}}],
        )["documentDetails"]
        return rows[0]["status"] if rows else None

    _await(_doc_status, lambda s: s == "INDEXED", budget_s=240, what="document INDEXED")
    return kb_id, ds_id


def _retriever(kb_id: str, label: str) -> dict:
    return {"description": label, "configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}


def _agentic(runtime, retrievers: list[dict]) -> dict:
    """Send one request and drain its stream: the events it carried, or the refusal it raised."""
    events: list[dict] = []
    try:
        response = runtime.agentic_retrieve_stream(
            messages=[{"role": "user", "content": {"text": _QUESTION}}],
            retrievers=retrievers,
            agenticRetrieveConfiguration={"foundationModelType": "MANAGED", "maxAgentIteration": 1},
            generateResponse=False,
        )
        for event in response["stream"]:
            events.append(event)
    except ClientError as exc:
        refusal = (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
        )
        return {"events": events, "refusal": refusal}
    return {"events": events, "refusal": None}


def _assert_not_found(outcome: dict, named: str, label: str) -> None:
    """The request was refused 404 ResourceNotFoundException with a message naming ``named``."""
    refusal = outcome["refusal"]
    assert refusal is not None, f"{label}: expected a not-found refusal; the request was accepted"
    status, code, message = refusal
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"{label}: expected 404 ResourceNotFoundException; got {status} {code}"
    )
    assert message.startswith("Knowledge Base with id ") and message.endswith(" does not exist"), (
        f"{label}: expected a knowledge-base not-found message; got {message!r}"
    )
    assert named in message, f"{label}: the not-found message does not name the requested id: {message!r}"


def _results(outcome: dict) -> list[dict]:
    finals = [e["result"] for e in outcome["events"] if "result" in e]
    assert len(finals) == 1, f"the stream must end in exactly one result event; got {len(finals)}"
    return finals[0]["results"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A retriever list naming one never-created knowledge base is refused whole with 404 before any
    event streams, wherever that entry sits, while the existing base alone answers with its own
    fact; once that base is deleted, the same request is refused naming it.
    """
    runtime = ctx.client("bedrock-agent-runtime")
    agent = ctx.client("bedrock-agent")
    role_arn = _service_role(ctx)
    code = ctx.unique_name("NB").upper().replace("-", "")
    kb_id, ds_id = _managed_kb_with_fact(ctx, role_arn, f"The north pier harbour beacon colour code is {code}.")
    existing = _retriever(kb_id, "north pier")

    def _answers_alone(label: str) -> None:
        # Which chunks an agentic answer keeps is model-driven, so the fact may take a few
        # identical requests to surface; every one of them must be accepted and single-sourced.
        texts: list[str] = []
        for _ in range(4):
            outcome = _agentic(runtime, [existing])
            assert outcome["refusal"] is None, (
                f"{label}: the existing base alone was refused: {outcome['refusal']!r}"
            )
            results = _results(outcome)
            sources = {r["sourceRetriever"]["identifier"] for r in results}
            assert sources <= {kb_id}, f"{label}: a single-base request returned sources {sorted(sources)!r}"
            texts = [r["content"]["text"] for r in results]
            if any(code in t for t in texts):
                return
        raise AssertionError(f"{label}: no result in 4 requests carried the ingested fact {code!r}; last {texts!r}")

    _answers_alone("before the refusals")

    for order, retrievers in (
        ("after", [existing, _retriever(_ABSENT_KB, "absent")]),
        ("before", [_retriever(_ABSENT_KB, "absent"), existing]),
    ):
        refused = _agentic(runtime, retrievers)
        _assert_not_found(refused, _ABSENT_KB, f"with the never-created base {order} the existing one")
        # Effect absent: no trace or result for the existing base escapes a refused request.
        assert refused["events"] == [], (
            f"a refused request still streamed {len(refused['events'])} event(s): "
            f"{[sorted(e) for e in refused['events']]!r}"
        )

    # The identical request without the unknown entry still answers.
    _answers_alone("after the refusals")

    agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    _await(
        lambda: _gone_kb(agent, kb_id),
        bool,
        budget_s=_budget(ctx, _KB_GONE_BUDGET_S, 30.0),
        what="deleted knowledge base answering ResourceNotFoundException",
    )
    dead = _agentic(runtime, [existing])
    _assert_not_found(dead, kb_id, "a request naming the deleted base")
    assert dead["events"] == [], f"a request naming the deleted base streamed {len(dead['events'])} event(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
