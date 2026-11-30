"""send-message-reply-pairs-with-customer-turn."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-reply-pairs-with-customer-turn"
GROUP = "conversation"
SERVICES = ["qconnect"]

_ASK = "Can I change the delivery address on an order that has already shipped?"
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _drop(undo, *missing: str):
    """Cleanup running ``undo``; only the listed codes count as the resource being gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _reply(qc, ctx, assistant_id: str, session_id: str, token: str) -> dict:
    """GetNextMessage for ``token`` once the conversation has left PROCESSING."""
    deadline = time.monotonic() + _budget(ctx, 180.0, 30)
    while True:
        answer = qc.get_next_message(
            assistantId=assistant_id, sessionId=session_id, nextMessageToken=token
        )
        if answer["conversationState"]["status"] != "PROCESSING":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"the conversation stayed PROCESSING: {answer['conversationState']!r}")
        time.sleep(2)


def _history(qc, assistant_id: str, session_id: str) -> dict[str, tuple[str, str]]:
    """messageId -> (participant, text) for every text turn in the session, across pages."""
    turns, token = {}, None
    while True:
        kwargs = {"assistantId": assistant_id, "sessionId": session_id, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = qc.list_messages(**kwargs)
        for m in page["messages"]:
            if "text" in m["value"]:
                turns[m["messageId"]] = (m["participant"], m["value"]["text"].get("value"))
        token = page.get("nextToken")
        if not token:
            return turns


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A message sent to a session gets a BOT reply through its nextMessageToken that names the sent
    message, and the session history holds the customer turn under the id SendMessage returned.
    """
    qc = ctx.client("qconnect")
    tag = {"sim2real": CHECK}

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"), knowledgeBaseType="CUSTOM", tags=tag
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_drop(lambda k=kb_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                         "ResourceNotFoundException"))

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-behav-as-"), type="AGENT", tags=tag
    )["assistant"]["assistantId"]
    ctx.on_cleanup(_drop(lambda a=assistant_id: qc.delete_assistant(assistantId=a),
                         "ResourceNotFoundException"))

    link = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags=tag,
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(_drop(
        lambda a=assistant_id, s=link: qc.delete_assistant_association(
            assistantId=a, assistantAssociationId=s),
        "ResourceNotFoundException"))

    session_id = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-behav-se-"), tags=tag
    )["session"]["sessionId"]

    sent = qc.send_message(
        assistantId=assistant_id,
        sessionId=session_id,
        type="TEXT",
        message={"value": {"text": {"value": _ASK}}},
    )
    asked = sent["requestMessageId"]
    assert _UUID.match(asked), f"requestMessageId is not a UUID: {asked!r}"

    reply = _reply(qc, ctx, assistant_id, session_id, sent["nextMessageToken"])
    assert reply["conversationState"]["status"] == "READY", (
        f"conversation ended {reply['conversationState']!r}, expected READY"
    )
    assert reply["requestMessageId"] == asked, (
        f"the reply names request {reply['requestMessageId']!r}, not the sent message"
    )
    assert reply["type"] == "TEXT", f"reply type {reply['type']!r}, expected TEXT"
    bot = reply["response"]
    assert bot["participant"] == "BOT", f"reply participant {bot['participant']!r}, expected BOT"
    assert bot["messageId"] != asked and _UUID.match(bot["messageId"]), (
        f"reply messageId {bot['messageId']!r} should be a new UUID distinct from the request"
    )
    spoken = bot["value"]["text"]["value"]
    assert spoken.strip(), f"the BOT reply carries no text: {bot['value']!r}"

    deadline = time.monotonic() + _budget(ctx, 120.0, 30)
    while True:
        turns = _history(qc, assistant_id, session_id)
        if asked in turns and bot["messageId"] in turns:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"history never held both turns: {sorted(turns.values())!r}")
        time.sleep(2)
    assert turns[asked] == ("CUSTOMER", _ASK), (
        f"history holds the sent turn as {turns[asked]!r}, expected ('CUSTOMER', the sent text)"
    )
    assert turns[bot["messageId"]] == ("BOT", spoken), (
        f"history holds the reply as {turns[bot['messageId']]!r}, not the text GetNextMessage returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
