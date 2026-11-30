"""update-quick-response-to-taken-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-quick-response-to-taken-name-rejected"
GROUP = "quick-responses"
SERVICES = ["qconnect"]


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` the call is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _make_reply(ctx, qc, kb_id: str, name: str, text: str) -> str:
    qr_id = qc.create_quick_response(
        knowledgeBaseId=kb_id, name=name, content={"content": text}, tags={"sim2real": CHECK}
    )["quickResponse"]["quickResponseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id),
            "ResourceNotFoundException",
        )
    )
    return qr_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a quick response to a name another one in the knowledge base holds is refused and
    leaves both names as they were, while a rename to an unused name is applied.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-ren-kb-"),
        knowledgeBaseType="QUICK_RESPONSES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget(ctx, 120.0, 30)
    kb_status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    while kb_status not in ("ACTIVE", "CREATE_FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        kb_status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    assert kb_status == "ACTIVE", f"knowledge base settled in {kb_status!r}, expected 'ACTIVE'"

    held_name = ctx.unique_name("sim2real-qc-held-")
    mover_name = ctx.unique_name("sim2real-qc-mover-")
    held_id = _make_reply(ctx, qc, kb_id, held_name, "Thanks for waiting.")
    mover_id = _make_reply(ctx, qc, kb_id, mover_name, "We will call you back.")

    got = _refusal(lambda: qc.update_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id, name=held_name))
    assert got == ("ConflictException", "Name is already in use"), f"renaming onto a held name answered {got!r}"

    mover = qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id)["quickResponse"]
    held = qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=held_id)["quickResponse"]
    assert mover["name"] == mover_name, f"the refused rename still changed the name to {mover['name']!r}"
    assert held["name"] == held_name, f"the holder's name changed to {held['name']!r}"

    fresh_name = ctx.unique_name("sim2real-qc-fresh-")
    qc.update_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id, name=fresh_name)
    renamed = qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id)["quickResponse"]
    assert renamed["name"] == fresh_name, f"a rename to an unused name read back {renamed['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
