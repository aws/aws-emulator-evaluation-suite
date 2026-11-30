"""get-next-message-token-from-another-session-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-next-message-token-from-another-session-rejected"
GROUP = "session-isolation"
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


def _denial(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; a success raises quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it returned {result!r}")


def _settle(read, ok, label: str, budget_s: float = 90.0):
    """Read until ``ok(value)``; raise with the last value when the budget runs out."""
    cutoff = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > cutoff:
            raise AssertionError(f"{label} never held; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nextMessageToken from one session is refused by GetNextMessage on a sibling session of the
    same assistant with ResourceNotFoundException, and still returns the reply in its own session.
    """
    qc = ctx.client("qconnect")
    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-gnm-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    assert _UUID.fullmatch(assistant_id), "CreateAssistant returned an assistantId that is not a UUID"
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    _settle(
        lambda: qc.get_assistant(assistantId=assistant_id)["assistant"]["status"],
        lambda s: s == "ACTIVE",
        "assistant ACTIVE",
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-gnm-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _settle(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )
    association_id = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags={"sim2real": CHECK},
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(
                assistantId=assistant_id, assistantAssociationId=association_id
            ),
            "ResourceNotFoundException",
        )
    )
    talking = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-qc-gnm-a-"), tags={"sim2real": CHECK}
    )["session"]["sessionId"]
    assert _UUID.fullmatch(talking), "CreateSession returned a sessionId that is not a UUID"
    sibling = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-qc-gnm-b-"), tags={"sim2real": CHECK}
    )["session"]["sessionId"]
    assert _UUID.fullmatch(sibling), "the second CreateSession returned a sessionId that is not a UUID"
    assert sibling != talking, "two CreateSession calls returned the same sessionId"

    sent = qc.send_message(
        assistantId=assistant_id,
        sessionId=talking,
        type="TEXT",
        message={"value": {"text": {"value": "Is gift wrapping available?"}}},
    )
    token = sent["nextMessageToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 2048, (
        f"SendMessage returned a nextMessageToken of {len(str(token or ''))} characters, expected 1 to 2048"
    )
    assert _UUID.fullmatch(sent["requestMessageId"]), "SendMessage returned a requestMessageId that is not a UUID"

    own = qc.get_next_message(assistantId=assistant_id, sessionId=talking, nextMessageToken=token)
    assert own["requestMessageId"] == sent["requestMessageId"], "the reply answered a different request"
    reply_id = own["response"]["messageId"]
    assert _UUID.fullmatch(reply_id), "GetNextMessage returned a reply messageId that is not a UUID"

    got = _denial(lambda: qc.get_next_message(assistantId=assistant_id, sessionId=sibling, nextMessageToken=token))
    code, message = got
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("Message ")
        and message.endswith(f" not found under Session {sibling}")
    ), (
        f"the other session's token was answered with {got!r}, expected ResourceNotFoundException naming the "
        "token as a message not found under the session it was replayed against"
    )

    sibling_ids = [
        m["messageId"]
        for m in qc.list_messages(assistantId=assistant_id, sessionId=sibling, maxResults=100)["messages"]
    ]
    assert reply_id not in sibling_ids, "the refused token placed the reply in the sibling session"
    assert sent["requestMessageId"] not in sibling_ids, "the message sent to one session was listed in the other"

    again = qc.get_next_message(assistantId=assistant_id, sessionId=talking, nextMessageToken=token)
    assert again["response"]["messageId"] == reply_id, (
        "after the refusal the token no longer returned the same reply in its own session"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
