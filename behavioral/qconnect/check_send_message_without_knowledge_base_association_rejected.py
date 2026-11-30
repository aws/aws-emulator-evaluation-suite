"""send-message-without-knowledge-base-association-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-without-knowledge-base-association-rejected"
GROUP = "conversation"
SERVICES = ["qconnect"]

_QUESTION = "Which days of the week is the help desk staffed?"
_NO_ASSOCIATION = "Could not find Active Association of type KNOWLEDGE_BASE"


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _gone(undo, *missing: str):
    """Cleanup that calls ``undo`` and treats only the named codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _customer_texts(qc, assistant_id: str, session_id: str) -> list[str]:
    """Every CUSTOMER text turn the session's history holds, across all pages."""
    texts, token = [], None
    while True:
        kwargs = {"assistantId": assistant_id, "sessionId": session_id, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = qc.list_messages(**kwargs)
        for m in page["messages"]:
            if m["participant"] == "CUSTOMER" and "text" in m["value"]:
                texts.append(m["value"]["text"].get("value"))
        token = page.get("nextToken")
        if not token:
            return texts


def _send(qc, assistant_id: str, session_id: str) -> dict:
    return qc.send_message(
        assistantId=assistant_id,
        sessionId=session_id,
        type="TEXT",
        message={"value": {"text": {"value": _QUESTION}}},
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A session of an assistant with no knowledge base association refuses SendMessage and records
    no turn. A session takes the association when it is created: one created after the association
    accepts the same message into its history, while the earlier session still refuses it.
    """
    qc = ctx.client("qconnect")
    tag = {"sim2real": CHECK}

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"), knowledgeBaseType="CUSTOM", tags=tag
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone(lambda k=kb_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                         "ResourceNotFoundException"))

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-behav-as-"), type="AGENT", tags=tag
    )["assistant"]["assistantId"]
    ctx.on_cleanup(_gone(lambda a=assistant_id: qc.delete_assistant(assistantId=a),
                         "ResourceNotFoundException"))

    bare = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-behav-se-"), tags=tag
    )["session"]["sessionId"]

    got = _refusal(lambda: _send(qc, assistant_id, bare))
    assert got == ("ResourceNotFoundException", _NO_ASSOCIATION), (
        f"SendMessage with no knowledge base association answered {got!r}"
    )

    assoc = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags=tag,
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(_gone(
        lambda a=assistant_id, s=assoc: qc.delete_assistant_association(
            assistantId=a, assistantAssociationId=s),
        "ResourceNotFoundException"))

    linked = qc.create_session(
        assistantId=assistant_id, name=ctx.unique_name("sim2real-behav-se-"), tags=tag
    )["session"]["sessionId"]
    sent = _send(qc, assistant_id, linked)
    assert sent["nextMessageToken"], f"SendMessage returned no nextMessageToken: {sent!r}"

    deadline = time.monotonic() + _budget(ctx, 120.0, 30)
    while True:
        history = _customer_texts(qc, assistant_id, linked)
        if _QUESTION in history:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted message never entered the history: {history!r}")
        time.sleep(2)
    assert history.count(_QUESTION) == 1, (
        f"the accepted message appears {history.count(_QUESTION)} times: {history!r}"
    )

    again = _refusal(lambda: _send(qc, assistant_id, bare))
    assert again == ("ResourceNotFoundException", _NO_ASSOCIATION), (
        f"SendMessage on the session created before the association answered {again!r}"
    )
    recorded = _customer_texts(qc, assistant_id, bare)
    assert _QUESTION not in recorded, f"a refused message entered the history: {recorded!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
