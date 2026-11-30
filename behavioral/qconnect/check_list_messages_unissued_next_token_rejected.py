"""list-messages-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-messages-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["qconnect"]

_FORGED_TOKEN = "Zm9yZ2VkLXBhZ2UtbWFya2Vy"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_for(read, done, what: str, budget_s: float = 90.0):
    """Re-read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _session_with_conversation(ctx, qc) -> tuple[str, str]:
    """An assistant backed by an empty custom knowledge base, and one session on it."""
    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-lmtok-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    assert _UUID.fullmatch(assistant_id), "CreateAssistant returned an assistantId that is not a UUID"
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    _wait_for(
        lambda: qc.get_assistant(assistantId=assistant_id)["assistant"]["status"],
        lambda s: s == "ACTIVE",
        "assistant ACTIVE",
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-lmtok-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )
    link_id = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags={"sim2real": CHECK},
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(assistantId=assistant_id, assistantAssociationId=link_id),
            "ResourceNotFoundException",
        )
    )
    session_id = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-qc-lmtok-s-"), tags={"sim2real": CHECK}
    )["session"]["sessionId"]
    assert _UUID.fullmatch(session_id), "CreateSession returned a sessionId that is not a UUID"
    return assistant_id, session_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMessages refuses a nextToken it never issued, while the token it did issue still yields
    a further page holding a different message of the session.
    """
    qc = ctx.client("qconnect")
    assistant_id, session_id = _session_with_conversation(ctx, qc)

    sent = qc.send_message(
        assistantId=assistant_id,
        sessionId=session_id,
        type="TEXT",
        message={"value": {"text": {"value": "Do you ship to Canada?"}}},
    )
    sent_id = sent["requestMessageId"]
    assert _UUID.fullmatch(sent_id), "SendMessage returned a requestMessageId that is not a UUID"

    def _all_ids():
        return [
            m["messageId"]
            for m in qc.list_messages(assistantId=assistant_id, sessionId=session_id, maxResults=100)["messages"]
        ]

    full = _wait_for(
        _all_ids, lambda ids: sent_id in ids and len(ids) >= 2, "the sent message and a reply listed"
    )
    malformed = [mid for mid in full if not _UUID.fullmatch(mid)]
    assert not malformed, f"ListMessages listed {len(malformed)} messageId(s) that are not UUIDs"

    first = qc.list_messages(assistantId=assistant_id, sessionId=session_id, maxResults=1)
    assert len(first["messages"]) == 1, f"a one-item page held {len(first['messages'])} messages"
    issued = first.get("nextToken")
    assert issued, f"a one-item page over {len(full)} messages carried no nextToken: {first!r}"
    assert issued != _FORGED_TOKEN, "the service issued the very token used as the forged one"

    got = _refusal(
        lambda: qc.list_messages(
            assistantId=assistant_id, sessionId=session_id, maxResults=1, nextToken=_FORGED_TOKEN
        )
    )
    assert got == ("ValidationException", ""), f"an unissued nextToken was answered with {got!r}"

    second = qc.list_messages(assistantId=assistant_id, sessionId=session_id, maxResults=1, nextToken=issued)
    assert len(second["messages"]) == 1, f"the issued token's page held {len(second['messages'])} messages, expected 1"
    first_id = first["messages"][0]["messageId"]
    second_id = second["messages"][0]["messageId"]
    assert second_id != first_id, "the issued token's page repeated the first page's message"
    after = _all_ids()
    assert second_id in after, "the issued token's page named a message the full listing does not hold"
    missing = sorted(set(full) - set(after))
    assert not missing, f"{len(missing)} message(s) vanished from the session after the refused listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
