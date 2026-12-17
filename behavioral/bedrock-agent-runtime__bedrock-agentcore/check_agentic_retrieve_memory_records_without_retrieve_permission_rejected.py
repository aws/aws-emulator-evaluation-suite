"""agentic-retrieve-memory-records-without-retrieve-permission-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "agentic-retrieve-memory-records-without-retrieve-permission-rejected"
GROUP = "memory-permissions"
SERVICES = ["bedrock-agent-runtime", "bedrock-agentcore"]

_CREATE_DEADLINE_S = 420.0
_DELETE_DEADLINE_S = 600.0
_IAM_TRIES = 9
_QUESTION = "What is my preferred lighthouse paint colour?"
_FACT = "The user's preferred lighthouse paint colour is teal."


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
    name = ctx.unique_name("sim2real_lrm_").replace("-", "_")[:48]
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
    role = ctx.unique_name("sim2real-lrm-kb-")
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
                name=ctx.unique_name("sim2real-lrm-"), roleArn=role_arn,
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


def _caller_policy(ctx, kb_id, memory_id, memory_actions):
    kb_arn = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:knowledge-base/{kb_id}"
    mem_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:memory/{memory_id}"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "bedrock:AgenticRetrieveStream", "Resource": "*"},
        {"Effect": "Allow", "Action": ["bedrock:Retrieve", "bedrock:GetDocumentContent"],
         "Resource": kb_arn},
        {"Effect": "Allow", "Action": "bedrock:InvokeModelWithResponseStream", "Resource": "*"},
        {"Effect": "Allow", "Action": memory_actions, "Resource": mem_arn},
    ]}


def _caller_role(ctx, iam, policy):
    """A role this account may assume, carrying ``policy`` inline."""
    role = ctx.unique_name("sim2real-lrm-caller-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="retrieve", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_quietly_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="retrieve"), "NoSuchEntity"))
    return role, arn


def _assumed_runtime(ctx, arn, session):
    """A bedrock-agent-runtime client signing as a fresh session of role ``arn``."""
    sts = ctx.client("sts")
    for attempt in range(_IAM_TRIES):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            # A just-created trust policy is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == _IAM_TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("bedrock-agent-runtime", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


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
    return _stream(lambda: runtime.agentic_retrieve_stream(
        messages=[{"role": "user", "content": {"text": _QUESTION}}],
        retrievers=[{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        agenticRetrieveConfiguration={"maxAgentIteration": 1},
        memoryConfiguration=memory_config,
        generateResponse=False,
    ))


def _traces(events, step):
    return [e["traceEvent"]["attributes"] for e in events
            if "traceEvent" in e and e["traceEvent"]["attributes"]["step"] == step]


def _memory_failures(events):
    """The failures of every trace that names the memory as a retrieval source."""
    return [f for e in events if "traceEvent" in e
            for a in [e["traceEvent"]["attributes"]]
            if any(m.get("retrievalType") == "BedrockAgentCoreMemory"
                   for m in a.get("retrievalMetadata", []))
            for f in a.get("failures", [])]


def _from_memory(attrs, memory_id):
    """The metadata of each retrieval item in one trace that AgentCore Memory returned."""
    return [item.get("metadata", {}) for item in attrs.get("retrievalResponse", [])
            if item.get("sourceRetriever", {}).get("identifier") == memory_id]


def _memory_hits(events, memory_id):
    """The metadata of every long-term record retrieval AgentCore Memory returned in a trace."""
    return [m for e in events if "traceEvent" in e
            for m in _from_memory(e["traceEvent"]["attributes"], memory_id)
            if "_memory_record_count" in m]


def _long_term(runtime, kb_id, config, denied):
    """The long-term stream once its memory failures differ from ``denied``."""
    events = None
    for attempt in range(_IAM_TRIES):
        events = _ask(runtime, kb_id, config)
        if _memory_failures(events) != denied:
            return events
        # A policy just written is not enforced until IAM propagates it.
        time.sleep(min(2 ** attempt, 15))
    return events


@tags("axis:rejection", "cap:c6", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Agentic retrieval needs bedrock-agentcore:RetrieveMemoryRecords only for retrievalConfigs:
    without it a session restore loads the session's event while a long-term memory retrieval is
    denied; once granted, the same retrieval returns the stored record.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-agentic-retrieve.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_id = _new_memory(ctx, control)
    kb_id = _empty_managed_kb(ctx, iam, agent)
    actor = ctx.unique_name("actor")
    session = ctx.unique_name("sess")
    namespace = f"/prefs/{actor}"
    data.batch_create_memory_records(memoryId=memory_id, records=[{
        "requestIdentifier": "paint",
        "namespaces": [namespace],
        "content": {"text": _FACT},
        "timestamp": datetime.datetime.now(datetime.timezone.utc),
    }])
    _until(lambda: [r["content"]["text"] for r in data.retrieve_memory_records(
               memoryId=memory_id, namespace=namespace,
               searchCriteria={"searchQuery": "lighthouse paint colour"})["memoryRecordSummaries"]],
           lambda texts: _FACT in texts, "memory record searchable", _CREATE_DEADLINE_S)
    data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session,
        eventTimestamp=datetime.datetime.now(datetime.timezone.utc),
        payload=[{"conversational": {"role": "USER",
                                     "content": {"text": "I am choosing paint for a lighthouse."}}},
                 {"conversational": {"role": "ASSISTANT",
                                     "content": {"text": "Happy to help pick a colour."}}}],
    )

    without = ["bedrock-agentcore:GetMemory", "bedrock-agentcore:ListEvents",
               "bedrock-agentcore:CreateEvent"]
    role, role_arn = _caller_role(ctx, iam, _caller_policy(ctx, kb_id, memory_id, without))
    runtime = _assumed_runtime(ctx, role_arn, "no-retrieve-records")

    restore = {"memoryId": memory_id, "sessionBinding": {"actorId": actor, "sessionId": session},
               "persistenceMode": "NONE"}
    plain = _ask(runtime, kb_id, restore)
    assert "result" in plain[-1], f"the restore-only stream ended on {plain[-1]!r}, not a result"
    failed = [a for e in plain if "traceEvent" in e
              for a in [e["traceEvent"]["attributes"]] if a["status"] == "FAILED" or a.get("failures")]
    assert not failed, f"a session restore needs no RetrieveMemoryRecords, yet steps failed: {failed!r}"
    loads = _traces(plain, "SessionHistoryLoad")
    assert loads and loads[-1]["status"] == "SUCCEEDED", f"the session history load ended {loads!r}"
    restored = [(m.get("_memory_session_id"), m.get("_memory_event_count"), m.get("_memory_message_count"))
                for m in _from_memory(loads[-1], memory_id)]
    assert restored == [(session, 1, 2)], (
        f"the restore must load the session's one event of two messages; it traced {restored!r}")
    assert _memory_hits(plain, memory_id) == [], "a request with no retrievalConfigs read long-term memory"

    long_term = {"memoryId": memory_id, "retrievalConfigs": [{"namespace": namespace}]}
    denied = [{"message": "AccessDeniedException (bedrock-agentcore:RetrieveMemoryRecords)"}]
    refused = _long_term(runtime, kb_id, long_term, [])
    assert _memory_failures(refused) == denied, (
        f"without RetrieveMemoryRecords the memory retrieval must report {denied!r}; "
        f"it reported {_memory_failures(refused)!r}")
    assert _memory_hits(refused, memory_id) == [], (
        f"the denied memory retrieval still returned {_memory_hits(refused, memory_id)!r}")

    granted = without + ["bedrock-agentcore:RetrieveMemoryRecords"]
    iam.put_role_policy(RoleName=role, PolicyName="retrieve",
                        PolicyDocument=json.dumps(_caller_policy(ctx, kb_id, memory_id, granted)))
    served = _long_term(runtime, kb_id, long_term, denied)
    assert _memory_failures(served) == [], (
        f"with RetrieveMemoryRecords granted the memory retrieval still failed: "
        f"{_memory_failures(served)!r}")
    counts = [h.get("_memory_record_count") for h in _memory_hits(served, memory_id)]
    assert 1 in counts, (
        f"the granted long-term retrieval must return the one stored record; record counts {counts!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
