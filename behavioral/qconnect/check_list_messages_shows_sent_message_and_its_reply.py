"""list-messages-shows-sent-message-and-its-reply."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-messages-shows-sent-message-and-its-reply"
GROUP = "pagination"
SERVICES = ["qconnect"]

_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ok, label: str, budget_s: float = 90.0):
    """Read until ``ok(value)``; on timeout raise with the last value read."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen; last read {value!r}")
        time.sleep(2)


def _listed(qc, assistant_id: str, session_id: str) -> dict:
    """Every message of the session, by id, following nextToken to the end."""
    found: dict = {}
    kwargs = {"assistantId": assistant_id, "sessionId": session_id, "maxResults": 100}
    while True:
        page = qc.list_messages(**kwargs)
        for m in page["messages"]:
            found[m["messageId"]] = m
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A message sent to a session, and the reply GetNextMessage returns for it, are both listed by
    ListMessages with their participants and the sent text, the reply stamped no earlier than it.
    """
    qc = ctx.client("qconnect")
    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-lmraw-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    assert _UUID.fullmatch(assistant_id), "CreateAssistant returned an assistantId that is not a UUID"
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    _poll(
        lambda: qc.get_assistant(assistantId=assistant_id)["assistant"]["status"],
        lambda s: s == "ACTIVE",
        "the assistant reaching ACTIVE",
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-lmraw-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _poll(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "the knowledge base reaching ACTIVE",
    )
    assoc_id = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags={"sim2real": CHECK},
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(assistantId=assistant_id, assistantAssociationId=assoc_id),
            "ResourceNotFoundException",
        )
    )
    session_id = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-qc-lmraw-s-"), tags={"sim2real": CHECK}
    )["session"]["sessionId"]
    assert _UUID.fullmatch(session_id), "CreateSession returned a sessionId that is not a UUID"

    text = "Can I change the delivery address on my order?"
    sent = qc.send_message(
        assistantId=assistant_id, sessionId=session_id, type="TEXT", message={"value": {"text": {"value": text}}}
    )
    sent_id = sent["requestMessageId"]
    assert _UUID.fullmatch(sent_id), "SendMessage returned a requestMessageId that is not a UUID"

    reply = qc.get_next_message(
        assistantId=assistant_id, sessionId=session_id, nextMessageToken=sent["nextMessageToken"]
    )
    assert reply["requestMessageId"] == sent_id, "GetNextMessage answered for a different request"
    assert reply["response"]["participant"] == "BOT", (
        f"the reply's participant was {reply['response']['participant']!r}, expected 'BOT'"
    )
    reply_id = reply["response"]["messageId"]
    assert _UUID.fullmatch(reply_id), "GetNextMessage returned a reply messageId that is not a UUID"
    assert reply_id != sent_id, "the reply carried the sent message's own id"

    again = qc.get_next_message(
        assistantId=assistant_id, sessionId=session_id, nextMessageToken=sent["nextMessageToken"]
    )
    assert again["response"]["messageId"] == reply_id, "the same nextMessageToken returned a different message"

    listed = _poll(
        lambda: _listed(qc, assistant_id, session_id),
        lambda found: sent_id in found and reply_id in found,
        "ListMessages showing the sent message and its reply",
    )
    mine = listed[sent_id]
    assert mine["participant"] == "CUSTOMER", f"the sent message was listed as {mine['participant']!r}"
    assert mine["value"]["text"]["value"] == text, (
        f"the sent message was listed with text {mine['value']['text']['value']!r}, expected {text!r}"
    )
    theirs = listed[reply_id]
    assert theirs["participant"] == "BOT", f"the reply was listed as {theirs['participant']!r}"
    assert theirs["timestamp"] >= mine["timestamp"], (
        f"the reply is stamped {theirs['timestamp']!r}, before the message it answers at {mine['timestamp']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
