"""persist-default-without-create-event-grant-writes-nothing."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "persist-default-without-create-event-grant-writes-nothing"
GROUP = "cross-service"
SERVICES = ["bedrock-agent-runtime", "bedrock-agentcore"]

_READY_WAIT_S = 360
_KB_DELETE_WAIT_S = 480
_MEMORY_DELETE_WAIT_S = 300
_OPENING = "We are planning the spring volunteer day for the community garden."
_REPLY = "The spring volunteer day planning has started."
_QUESTION = "What event are we planning for the community garden?"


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
                name=ctx.unique_name("sim2real-xsvc-persist-"),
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


def _session_events(core, memory_id: str, actor: str, session: str) -> list[dict]:
    pages = core.get_paginator("list_events").paginate(
        memoryId=memory_id, actorId=actor, sessionId=session, includePayloads=True
    )
    return [e for page in pages for e in page["events"]]


def _caller_policy(kb_arn: str, memory_arn: str, memory_actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:AgenticRetrieveStream", "Resource": "*"},
            {"Effect": "Allow", "Action": ["bedrock:Retrieve", "bedrock:GetDocumentContent"],
             "Resource": kb_arn},
            {"Effect": "Allow",
             "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": memory_actions, "Resource": memory_arn},
        ],
    })


def _caller_runtime(ctx, iam, sts, kb_arn: str, memory_arn: str, memory_actions: list[str]):
    """A runtime client signed as a fresh role of this account holding only the given grants."""
    name = ctx.unique_name("sim2real-xsvc-caller-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="retrieve",
                        PolicyDocument=_caller_policy(kb_arn, memory_arn, memory_actions))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="retrieve"), "NoSuchEntity"))
    pause = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="sim2real-retrieve")["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy takes a moment to reach STS.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    return ctx.client("bedrock-agent-runtime", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _restore_when_granted(runtime, request: dict) -> list[tuple[str, dict]]:
    """A NONE-mode stream, read again until the role's fresh grants let the restore succeed."""
    pause = 2.0
    for attempt in range(10):
        events, error = _stream_once_role_visible(runtime, request)
        loads = [b["attributes"] for k, b in events if k == "traceEvent"
                 and b["attributes"]["step"] == "SessionHistoryLoad"
                 and b["attributes"]["status"] == "SUCCEEDED"]
        if (error is None and loads) or attempt == 9:
            assert error is None and loads, (
                f"the restore never succeeded: error {error!r}, traces "
                f"{[b['attributes'] for k, b in events if k == 'traceEvent']!r}"
            )
            return events
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("the restore never answered")


def _failed_steps(events: list[tuple[str, dict]]) -> list[tuple[str, list]]:
    return [
        (b["attributes"]["step"], [f["message"] for f in b["attributes"].get("failures") or []])
        for k, b in events
        if k == "traceEvent" and b["attributes"]["status"] == "FAILED"
    ]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Without bedrock-agentcore:CreateEvent a caller still restores a session with persistenceMode
    NONE, but under DEFAULT its turn is not written; a twin role holding the grant persists it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-agentic-retrieve.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    agent = ctx.client("bedrock-agent")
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

    memory = control.create_memory(
        name=ctx.unique_name("sim2real_xsvc_persist_"), eventExpiryDuration=7,
        tags={"sim2real": CHECK},
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda: _drop_memory(control, memory_id))

    kb = _poll(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
               lambda k: k["status"] != "CREATING", _READY_WAIT_S, "knowledge base")
    assert kb["status"] == "ACTIVE", f"knowledge base settled in {kb['status']!r}"
    mem_state = _poll(lambda: _memory_status(control, memory_id), lambda s: s != "CREATING",
                      _READY_WAIT_S, "memory")
    assert mem_state == "ACTIVE", f"memory settled in {mem_state!r}, expected 'ACTIVE'"

    read_only = ["bedrock-agentcore:GetMemory", "bedrock-agentcore:ListEvents"]
    denied = _caller_runtime(ctx, iam, sts, kb["knowledgeBaseArn"], memory["arn"], read_only)
    granted = _caller_runtime(ctx, iam, sts, kb["knowledgeBaseArn"], memory["arn"],
                              [*read_only, "bedrock-agentcore:CreateEvent"])

    actor = ctx.unique_name("sim2real-actor-")
    sessions = {"denied": ctx.unique_name("sim2real-nocreate-"),
                "granted": ctx.unique_name("sim2real-create-")}
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    seed_ids = {}
    for who, session in sessions.items():
        seed_ids[who] = core.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session, eventTimestamp=start,
            payload=[{"conversational": {"role": "USER", "content": {"text": _OPENING}}},
                     {"conversational": {"role": "ASSISTANT", "content": {"text": _REPLY}}}],
        )["event"]["eventId"]

    def request(session: str, mode: str) -> dict:
        return {
            "messages": [{"role": "user", "content": {"text": _QUESTION}}],
            "retrievers": [{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
            "agenticRetrieveConfiguration": {"foundationModelType": "MANAGED"},
            "generateResponse": mode == "DEFAULT",
            "memoryConfiguration": {
                "memoryId": memory_id,
                "sessionBinding": {"actorId": actor, "sessionId": session},
                "persistenceMode": mode,
            },
        }

    # persistenceMode NONE needs no CreateEvent: the restore succeeds for both roles.
    for who, client in (("denied", denied), ("granted", granted)):
        events = _restore_when_granted(client, request(sessions[who], "NONE"))
        assert _failed_steps(events) == [], f"{who} NONE stream failed {_failed_steps(events)!r}"

    # Twin control: the role holding CreateEvent persists the DEFAULT turn as one event.
    events, error = _stream(granted, request(sessions["granted"], "DEFAULT"))
    assert error is None and _failed_steps(events) == [], (
        f"granted DEFAULT stream: error {error!r}, failed {_failed_steps(events)!r}"
    )
    answer = [b for k, b in events if k == "result"][-1]["generatedResponse"]["answer"]
    written = _session_events(core, memory_id, actor, sessions["granted"])
    assert len(written) == 2, f"the granted session holds {len(written)} events, expected 2"
    newest = max(written, key=lambda e: e["eventTimestamp"])
    turn = [(p["conversational"]["role"], p["conversational"]["content"]["text"])
            for p in newest["payload"]]
    assert turn == [("USER", _QUESTION), ("ASSISTANT", answer)], (
        f"the persisted turn is {turn!r}"
    )

    # Without CreateEvent the same DEFAULT turn is answered but never written.
    events, error = _stream(denied, request(sessions["denied"], "DEFAULT"))
    kinds = [k for k, _ in events]
    assert error is None and kinds and kinds[-1] == "result", (
        f"denied DEFAULT stream: kinds {kinds!r}, error {error!r}"
    )
    left = _session_events(core, memory_id, actor, sessions["denied"])
    tail = [(b["attributes"]["step"], b["attributes"]["status"], b["attributes"]["message"])
            for k, b in events if k == "traceEvent"][-3:]
    assert [e["eventId"] for e in left] == [seed_ids["denied"]], (
        f"the denied session holds {len(left)} events, expected only its seed; last traces {tail!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
