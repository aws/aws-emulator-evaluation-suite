"""send-message-through-foreign-assistant-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-through-foreign-assistant-rejected"
GROUP = "conversation"
SERVICES = ["qconnect"]

_LINE = "Is there a fee for paying an invoice by card?"
_STRAY = "Can an invoice be split across two cards?"
_REFUSAL = ("ResourceNotFoundException", "Session does not exist.")


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _purge(fn, *missing: str):
    """A cleanup calling ``fn`` where only the named codes mean it was already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _err(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; raise if it succeeds instead."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {resp!r}")


def _assistant(ctx, qc, kb_id: str) -> str:
    """An assistant of its own with ``kb_id`` associated; both torn down at the end."""
    aid = qc.create_assistant(
        name=ctx.unique_name("sim2real-behav-as-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    ctx.on_cleanup(_purge(lambda a=aid: qc.delete_assistant(assistantId=a),
                          "ResourceNotFoundException"))
    link = qc.create_assistant_association(
        assistantId=aid, associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id}, tags={"sim2real": CHECK},
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(_purge(
        lambda a=aid, s=link: qc.delete_assistant_association(
            assistantId=a, assistantAssociationId=s),
        "ResourceNotFoundException"))
    return aid


def _lines(qc, assistant_id: str, session_id: str) -> list[str]:
    """Texts of the CUSTOMER turns in the session history, across pages."""
    said, token = [], None
    while True:
        kwargs = {"assistantId": assistant_id, "sessionId": session_id, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = qc.list_messages(**kwargs)
        said += [m["value"]["text"].get("value") for m in page["messages"]
                 if m["participant"] == "CUSTOMER" and "text" in m["value"]]
        token = page.get("nextToken")
        if not token:
            return said


def _say(qc, assistant_id: str, session_id: str, text: str) -> dict:
    return qc.send_message(
        assistantId=assistant_id, sessionId=session_id, type="TEXT",
        message={"value": {"text": {"value": text}}},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SendMessage naming a session under an assistant that does not own it is refused as not found
    and adds no turn to that session: once the owning assistant's call has entered the history, the
    history holds that turn alone.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_purge(lambda k=kb_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                          "ResourceNotFoundException"))

    owner = _assistant(ctx, qc, kb_id)
    other = _assistant(ctx, qc, kb_id)
    session_id = qc.create_session(
        assistantId=owner, name=ctx.unique_name("sim2real-behav-se-"), tags={"sim2real": CHECK}
    )["session"]["sessionId"]

    got = _err(lambda: _say(qc, other, session_id, _STRAY))
    assert got == _REFUSAL, f"SendMessage through the other assistant answered {got!r}"

    sent = _say(qc, owner, session_id, _LINE)
    assert sent["nextMessageToken"], f"the owner's SendMessage returned no token: {sent!r}"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30)
    while True:
        after = _lines(qc, owner, session_id)
        if _LINE in after:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the owner's message never entered the history: {after!r}")
        time.sleep(2)
    assert after == [_LINE], f"history after the owner's call holds {after!r}, expected one line"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
