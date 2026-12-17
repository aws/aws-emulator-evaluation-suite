"""agentic-retrieve-planning-actions-target-knowledge-base-or-memory."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "agentic-retrieve-planning-actions-target-knowledge-base-or-memory"
GROUP = "memory-retrieval"
SERVICES = ["bedrock-agent-runtime", "bedrock-agentcore"]

_CREATE_DEADLINE_S = 420.0
_DELETE_DEADLINE_S = 600.0
_IAM_TRIES = 9
_QUESTION = "Which harbour does the user moor the ketch Albatross in?"
_FACT = "The user moors the ketch Albatross in Gullwick harbour."


def _until(read, done, what, budget_s):
    """Read until ``done`` holds; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    seen = read()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)
        seen = read()
    return seen


def _quietly_gone(undo, *missing):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _state_or_none(read):
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _new_memory(ctx, control):
    """An ACTIVE short-term memory owned by the check, deleted at the end."""
    name = ctx.unique_name("sim2real_lpa_").replace("-", "_")[:48]
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]["id"]
    read = lambda: control.get_memory(memoryId=memory_id)["memory"]["status"]

    ctx.on_cleanup(_quietly_gone(lambda: control.delete_memory(memoryId=memory_id),
                                 "ResourceNotFoundException"))
    status = _until(read, lambda s: s != "CREATING", "memory creation", _CREATE_DEADLINE_S)
    assert status == "ACTIVE", f"memory settled {status!r}, expected 'ACTIVE'"
    return memory_id


def _empty_managed_kb(ctx, iam, agent):
    """A managed knowledge base with no data source, so retrieval runs on an empty index."""
    role = ctx.unique_name("sim2real-lpa-kb-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    kb_id = None
    for attempt in range(_IAM_TRIES):
        try:
            kb_id = agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-lpa-"), roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "MANAGED",
                    "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            # The service cannot assume a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _IAM_TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    read = lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]

    def drop() -> None:
        _until(lambda: _state_or_none(read), lambda s: s != "CREATING", "knowledge base settle", _DELETE_DEADLINE_S)
        _quietly_gone(lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id),
                      "ResourceNotFoundException")()
        _until(lambda: _state_or_none(read), lambda s: s is None, "knowledge base delete", _DELETE_DEADLINE_S)

    ctx.on_cleanup(drop)
    status = _until(read, lambda s: s == "ACTIVE" or s == "FAILED", "knowledge base creation", _CREATE_DEADLINE_S)
    assert status == "ACTIVE", f"knowledge base settled {status!r}"
    return kb_id


_ROLE_SETTLING = ("dependencyFailedException",
                  "Bedrock was unable to assume the specified role. Provide necessary permissions "
                  "to Bedrock and retry the request.")


def _stream(start):
    """Every event of the stream ``start()`` opens, retrying while the KB role propagates."""
    for attempt in range(_IAM_TRIES):
        try:
            return list(start()["stream"])
        except EventStreamError as exc:
            err = exc.response["Error"]
            # The knowledge base assumes its role at query time; a new role may not be usable yet.
            if (err["Code"], err.get("Message")) != _ROLE_SETTLING or attempt == _IAM_TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _ask(runtime, kb_id, memory_config):
    """Every event of one agentic retrieval stream over the knowledge base."""
    extra = {"memoryConfiguration": memory_config} if memory_config else {}
    return _stream(lambda: runtime.agentic_retrieve_stream(
        messages=[{"role": "user", "content": {"text": _QUESTION}}],
        retrievers=[{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        agenticRetrieveConfiguration={"maxAgentIteration": 2},
        generateResponse=False,
        **extra,
    ))


def _attrs(events):
    return [e["traceEvent"]["attributes"] for e in events if "traceEvent" in e]


def _from_memory(attrs, memory_id):
    """The metadata of each retrieval item in one trace that AgentCore Memory returned."""
    return [item.get("metadata", {}) for item in attrs.get("retrievalResponse", [])
            if item.get("sourceRetriever", {}).get("identifier") == memory_id]


def _memory_hits(events, memory_id):
    """The metadata of every traced retrieval item that AgentCore Memory returned."""
    return [m for a in _attrs(events) for m in _from_memory(a, memory_id)]


def _check_planned(events, kb_id, memory_id):
    """The stream plans at least once, and each planned action is a knowledge base retrieve or a
    memoryRetrieve of this memory; returns the planned actions."""
    done = [a for a in _attrs(events) if a["step"] == "Planning" and a["status"] == "SUCCEEDED"]
    assert done, f"the stream completed no Planning step: {_attrs(events)!r}"
    for a in done:
        assert isinstance(a.get("actions", []), list), f"a Planning step's actions are {a.get('actions')!r}"
    planned = [act for a in done for act in a.get("actions", [])]
    for act in planned:
        # The action structure carries every member; only the one the planner chose is filled.
        kinds = sorted(k for k, v in act.items() if v)
        assert kinds in (["retrieve"], ["memoryRetrieve"]), f"a planned action was {act!r}"
        if kinds == ["retrieve"]:
            ids = {r.get("identifier") for r in act["retrieve"]["sourceRetrievers"]}
            assert ids <= {kb_id}, f"a planned retrieve targets {sorted(ids)!r}, not the knowledge base"
        else:
            got = act["memoryRetrieve"]
            assert got["memoryId"] == memory_id, (
                f"a memoryRetrieve names memory {got.get('memoryId')!r}, not the configured one")
            assert got["inputQuery"].get("text", "").strip(), f"a memoryRetrieve has no query: {got!r}"
    return planned


@tags("axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With retrievalConfigs, agentic retrieval returns an AgentCore Memory record and draws only on
    the knowledge base and the memory; a continued session restores its event. Every planned action
    targets the knowledge base or the memory, and a planned memoryRetrieve returns the record.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-agentic-retrieve.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    runtime = ctx.client("bedrock-agent-runtime")

    memory_id = _new_memory(ctx, control)
    kb_id = _empty_managed_kb(ctx, iam, agent)
    actor = ctx.unique_name("actor")
    namespace = f"/boats/{actor}"
    made = data.batch_create_memory_records(memoryId=memory_id, records=[{
        "requestIdentifier": "mooring",
        "namespaces": [namespace],
        "content": {"text": _FACT},
        "timestamp": datetime.datetime.now(datetime.timezone.utc),
    }])
    assert [r["status"] for r in made["successfulRecords"]] == ["SUCCEEDED"], (
        f"the memory record was not stored: {made!r}")
    _until(lambda: [r["content"]["text"] for r in data.retrieve_memory_records(
               memoryId=memory_id, namespace=namespace,
               searchCriteria={"searchQuery": "ketch Albatross harbour"})["memoryRecordSummaries"]],
           lambda texts: _FACT in texts, "memory record searchable", _CREATE_DEADLINE_S)

    bare = _ask(runtime, kb_id, None)
    assert "result" in bare[-1], f"the memory-free stream ended on {bare[-1]!r}"
    sources = {m.get("retrievalType") for a in _attrs(bare) for m in a.get("retrievalMetadata", [])}
    assert sources == {"BedrockKnowledgeBase"}, (
        f"without memoryConfiguration only the knowledge base may be a source; saw {sorted(sources)!r}")
    assert _memory_hits(bare, memory_id) == [], "a request without memory read the memory"

    long_term = {"memoryId": memory_id, "retrievalConfigs": [{"namespace": namespace}]}
    events = _ask(runtime, kb_id, long_term)
    assert "result" in events[-1], f"the memory stream ended on {events[-1]!r}"
    hits = _memory_hits(events, memory_id)
    assert {(h.get("_memory_namespace"), h.get("_memory_record_count")) for h in hits
            if h.get("_memory_record_count")} == {(namespace, 1)}, (
        f"a traced memory retrieval must return the one stored record of {namespace!r}; got {hits!r}")
    sourced = {m.get("retrievalType") for a in _attrs(events) for m in a.get("retrievalMetadata", [])}
    assert sourced <= {"BedrockKnowledgeBase", "BedrockAgentCoreMemory"}, (
        f"with retrievalConfigs only the knowledge base and the memory may be sources; saw {sorted(sourced)!r}")
    _check_planned(events, kb_id, memory_id)

    session = ctx.unique_name("sess")
    data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session,
        eventTimestamp=datetime.datetime.now(datetime.timezone.utc),
        payload=[{"conversational": {"role": "USER", "content": {"text": "I own the ketch Albatross."}}},
                 {"conversational": {"role": "ASSISTANT", "content": {"text": "Noted, a fine boat."}}}],
    )
    continued = _ask(runtime, kb_id, {**long_term, "persistenceMode": "NONE",
                                      "sessionBinding": {"actorId": actor, "sessionId": session}})
    assert "result" in continued[-1], f"the continued-session stream ended on {continued[-1]!r}"
    loads = [a for a in _attrs(continued) if a["step"] == "SessionHistoryLoad"]
    assert loads and loads[-1]["status"] == "SUCCEEDED", f"the session history load ended {loads!r}"
    restored = [(m.get("_memory_session_id"), m.get("_memory_event_count"), m.get("_memory_message_count"))
                for m in _from_memory(loads[-1], memory_id)]
    assert restored == [(session, 1, 2)], (
        f"the load must restore the session's one event of two messages; it traced {restored!r}")
    planned = _check_planned(continued, kb_id, memory_id)
    if any(act.get("memoryRetrieve") for act in planned):
        found = [h.get("_memory_record_count") for a in _attrs(continued) if a["step"] == "Retrieval"
                 for h in _from_memory(a, memory_id)]
        assert found and set(found) == {1}, (
            f"a planned memory search must return the one stored record; counts {found!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
