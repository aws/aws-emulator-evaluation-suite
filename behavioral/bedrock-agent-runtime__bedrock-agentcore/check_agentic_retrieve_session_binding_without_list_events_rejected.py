"""agentic-retrieve-session-binding-without-list-events-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "agentic-retrieve-session-binding-without-list-events-rejected"
GROUP = "memory-permissions"
SERVICES = ["bedrock-agent-runtime", "bedrock-agentcore"]

_CREATE_DEADLINE_S = 420.0
_DELETE_DEADLINE_S = 600.0
_IAM_TRIES = 9
_QUESTION = "Which lighthouse colour did we agree on for the brochure?"
_FACT = "The brochure shows the lighthouse painted teal."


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
    name = ctx.unique_name("sim2real_lev_").replace("-", "_")[:48]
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
    role = ctx.unique_name("sim2real-lev-kb-")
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
                name=ctx.unique_name("sim2real-lev-"), roleArn=role_arn,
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
    role = ctx.unique_name("sim2real-lev-caller-")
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


def _from_memory(attrs, memory_id):
    """The metadata of each retrieval item in one trace that AgentCore Memory returned."""
    return [item.get("metadata", {}) for item in attrs.get("retrievalResponse", [])
            if item.get("sourceRetriever", {}).get("identifier") == memory_id]


def _history_load(runtime, kb_id, restore, denied):
    """The restore's final SessionHistoryLoad trace once it no longer reports ``denied``."""
    last = None
    for attempt in range(_IAM_TRIES):
        events = _ask(runtime, kb_id, restore)
        loads = _traces(events, "SessionHistoryLoad")
        assert loads, f"a sessionBinding stream carried no SessionHistoryLoad trace: {events!r}"
        last = (loads[-1], events)
        if loads[-1].get("failures") != denied:
            return last
        # A policy just written is not enforced until IAM propagates it.
        time.sleep(min(2 ** attempt, 15))
    return last


@tags("axis:rejection", "cap:c6", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Agentic retrieval needs bedrock-agentcore:ListEvents only for a sessionBinding: without it,
    long-term memory returns its record while a session restore fails its SessionHistoryLoad step;
    once granted, the same restore loads the session's event.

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
    namespace = f"/facts/{actor}"
    made = data.batch_create_memory_records(memoryId=memory_id, records=[{
        "requestIdentifier": "brochure",
        "namespaces": [namespace],
        "content": {"text": _FACT},
        "timestamp": datetime.datetime.now(datetime.timezone.utc),
    }])
    assert [r["status"] for r in made["successfulRecords"]] == ["SUCCEEDED"], (
        f"the memory record was not stored: {made!r}")
    _until(lambda: [r["content"]["text"] for r in data.retrieve_memory_records(
               memoryId=memory_id, namespace=namespace,
               searchCriteria={"searchQuery": "brochure lighthouse colour"})["memoryRecordSummaries"]],
           lambda texts: _FACT in texts, "memory record searchable", _CREATE_DEADLINE_S)
    data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session,
        eventTimestamp=datetime.datetime.now(datetime.timezone.utc),
        payload=[{"conversational": {"role": "USER",
                                     "content": {"text": "Let us paint the lighthouse teal."}}},
                 {"conversational": {"role": "ASSISTANT",
                                     "content": {"text": "Teal it is for the brochure."}}}],
    )

    without = ["bedrock-agentcore:GetMemory", "bedrock-agentcore:RetrieveMemoryRecords",
               "bedrock-agentcore:CreateEvent"]
    role, role_arn = _caller_role(ctx, iam, _caller_policy(ctx, kb_id, memory_id, without))
    runtime = _assumed_runtime(ctx, role_arn, "no-list-events")

    long_term = {"memoryId": memory_id, "retrievalConfigs": [{"namespace": namespace}]}
    plain = _ask(runtime, kb_id, long_term)
    assert "result" in plain[-1], f"the long-term-only stream ended on {plain[-1]!r}, not a result"
    failed = [a for e in plain if "traceEvent" in e
              for a in [e["traceEvent"]["attributes"]] if a["status"] == "FAILED"]
    assert not failed, f"long-term memory alone needs no ListEvents, yet steps failed: {failed!r}"
    assert not _traces(plain, "SessionHistoryLoad"), (
        "a request with no sessionBinding must not load session history")
    served = [(m.get("_memory_namespace"), m.get("_memory_record_count"))
              for e in plain if "traceEvent" in e
              for m in _from_memory(e["traceEvent"]["attributes"], memory_id)
              if m.get("_memory_record_count")]
    assert served == [(namespace, 1)], (
        f"long-term memory must return the one stored record of {namespace!r}; it traced {served!r}")

    restore = {"memoryId": memory_id, "sessionBinding": {"actorId": actor, "sessionId": session},
               "persistenceMode": "NONE"}
    denied = [{"message": "AccessDeniedException (bedrock-agentcore:ListEvents)"}]
    load, events = _history_load(runtime, kb_id, restore, None)
    assert (load["status"], load.get("failures")) == ("FAILED", denied), (
        f"without ListEvents the history load must fail with {denied!r}; it ended {load!r}")
    assert "result" in events[-1], f"the refused restore's stream ended on {events[-1]!r}"

    leaked = [m for e in events if "traceEvent" in e
              for m in _from_memory(e["traceEvent"]["attributes"], memory_id)
              if m.get("_memory_session_id") == session]
    assert not leaked, f"the refused restore still traced items from the session: {leaked!r}"

    granted = without + ["bedrock-agentcore:ListEvents"]
    iam.put_role_policy(RoleName=role, PolicyName="retrieve",
                        PolicyDocument=json.dumps(_caller_policy(ctx, kb_id, memory_id, granted)))
    load, events = _history_load(runtime, kb_id, restore, denied)
    assert (load["status"], load.get("failures")) == ("SUCCEEDED", None), (
        f"with ListEvents granted the same restore must load the history; it ended {load!r}")
    restored = [(m.get("_memory_session_id"), m.get("_memory_event_count"), m.get("_memory_message_count"))
                for m in _from_memory(load, memory_id)]
    assert restored == [(session, 1, 2)], (
        f"the granted load must restore the session's one event of two messages; it traced {restored!r}")
    assert "result" in events[-1], f"the granted restore's stream ended on {events[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
