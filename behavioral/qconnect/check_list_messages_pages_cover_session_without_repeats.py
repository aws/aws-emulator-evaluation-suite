"""list-messages-pages-cover-session-without-repeats."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-messages-pages-cover-session-without-repeats"
GROUP = "pagination"
SERVICES = ["qconnect"]

_QUESTIONS = ("Where is my parcel?", "How do I return a damaged item?")
_MAX_PAGES = 30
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


def _until(read, ok, label: str, budget_s: float = 90.0):
    """Read until ``ok(value)``; raise with the last value once the budget is spent."""
    limit = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"timed out waiting for {label}; last read {value!r}")
        time.sleep(2)


def _walk(qc, assistant_id: str, session_id: str, page_size: int) -> list[list[str]]:
    """The message ids of each page, following nextToken until a page carries none."""
    pages: list[list[str]] = []
    kwargs = {"assistantId": assistant_id, "sessionId": session_id, "maxResults": page_size}
    for _ in range(_MAX_PAGES):
        page = qc.list_messages(**kwargs)
        pages.append([m["messageId"] for m in page["messages"]])
        if not page.get("nextToken"):
            return pages
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError(f"ListMessages still issued a nextToken after {_MAX_PAGES} pages of {page_size}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following ListMessages' nextToken page by page reaches a last page with none, and the pages
    hold every message of the session exactly once, at each page size.
    """
    qc = ctx.client("qconnect")
    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-lmpg-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    assert _UUID.fullmatch(assistant_id), "CreateAssistant returned an assistantId that is not a UUID"
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    _until(
        lambda: qc.get_assistant(assistantId=assistant_id)["assistant"]["status"],
        lambda s: s == "ACTIVE",
        "the assistant to be ACTIVE",
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-lmpg-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _until(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "the knowledge base to be ACTIVE",
    )
    assoc = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags={"sim2real": CHECK},
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(assistantId=assistant_id, assistantAssociationId=assoc),
            "ResourceNotFoundException",
        )
    )
    session_id = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-qc-lmpg-s-"), tags={"sim2real": CHECK}
    )["session"]["sessionId"]
    assert _UUID.fullmatch(session_id), "CreateSession returned a sessionId that is not a UUID"

    sent_ids = []
    for question in _QUESTIONS:
        sent = qc.send_message(
            assistantId=assistant_id,
            sessionId=session_id,
            type="TEXT",
            message={"value": {"text": {"value": question}}},
        )
        assert _UUID.fullmatch(sent["requestMessageId"]), "SendMessage returned a requestMessageId that is not a UUID"
        sent_ids.append(sent["requestMessageId"])
        qc.get_next_message(
            assistantId=assistant_id, sessionId=session_id, nextMessageToken=sent["nextMessageToken"]
        )

    def _snapshot():
        return sorted(
            m["messageId"]
            for m in qc.list_messages(assistantId=assistant_id, sessionId=session_id, maxResults=100)["messages"]
        )

    # The assistant may add follow-up replies; page only once three reads in a row agree.
    history: list = []

    def _settled():
        history.append(_snapshot())
        return history[-3:]

    _until(
        _settled,
        lambda last: len(last) == 3 and last[0] == last[1] == last[2] and set(sent_ids) <= set(last[0]),
        "the session's messages to stop changing",
        budget_s=120.0,
    )
    expected = history[-1]
    malformed = [mid for mid in expected if not _UUID.fullmatch(mid)]
    assert not malformed, f"ListMessages listed {len(malformed)} messageId(s) that are not UUIDs"
    assert len(expected) >= len(_QUESTIONS) * 2, (
        f"the session listed {len(expected)} messages for {len(_QUESTIONS)} questions and their replies"
    )

    for size in (1, 3):
        pages = _walk(qc, assistant_id, session_id, size)
        flat = [mid for page in pages for mid in page]
        oversized = [len(p) for p in pages if len(p) > size]
        assert not oversized, f"pages of maxResults={size} held {oversized} messages"
        assert len(flat) == len(set(flat)), (
            f"maxResults={size}: {len(flat) - len(set(flat))} message(s) appeared on more than one page"
        )
        assert sorted(flat) == expected, (
            f"maxResults={size}: {len(pages)} pages held {len(flat)} messages, the session holds "
            f"{len(expected)}; {len(set(expected) - set(flat))} missing, {len(set(flat) - set(expected))} extra"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
