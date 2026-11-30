"""update-quick-response-content-visible-to-get-and-search."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-quick-response-content-visible-to-get-and-search"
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


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last value {value!r}")
        time.sleep(2)


def _search_content(qc, kb_id: str, word: str) -> set:
    """Ids of the quick responses whose content contains ``word``, across every page.

    A new knowledge base answers ResourceNotFoundException until its search index exists.
    """
    found, token = set(), None
    while True:
        kwargs = {"nextToken": token} if token else {}
        try:
            page = qc.search_quick_responses(
                knowledgeBaseId=kb_id,
                searchExpression={"queries": [{"name": "content", "values": [word], "operator": "CONTAINS"}]},
                **kwargs,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return found
        found |= {r["quickResponseId"] for r in page["results"]}
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateQuickResponse replaces the text and drops the description: GetQuickResponse serves the
    new text without a description, and a content search finds the new word and not the old one.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-upd-kb-"),
        knowledgeBaseType="QUICK_RESPONSES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    kb_status = _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        budget_s=_budget(ctx, 120.0, 30),
        what="knowledge base terminal status",
    )
    assert kb_status == "ACTIVE", f"knowledge base settled in {kb_status!r}, expected 'ACTIVE'"

    run_word = ctx.unique_name("w").replace("-", "")
    old_word, new_word = f"amber{run_word}", f"cobalt{run_word}"
    qr_id = qc.create_quick_response(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-qc-upd-"),
        content={"content": f"Ticket noted under {old_word} reference."},
        description="greeting before the edit",
        tags={"sim2real": CHECK},
    )["quickResponse"]["quickResponseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id),
            "ResourceNotFoundException",
        )
    )
    _wait_for(
        lambda: _search_content(qc, kb_id, old_word),
        lambda ids: qr_id in ids,
        budget_s=_budget(ctx, 120.0, 30),
        what="the original word in a content search",
    )

    new_text = f"Ticket moved under {new_word} reference."
    qc.update_quick_response(
        knowledgeBaseId=kb_id, quickResponseId=qr_id, content={"content": new_text}, removeDescription=True
    )

    got = qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id)["quickResponse"]
    plain = got.get("contents", {}).get("plainText", {}).get("content")
    assert plain == new_text, f"GetQuickResponse served {plain!r} after the update, expected {new_text!r}"
    assert "description" not in got, f"removeDescription left description {got.get('description')!r}"

    after = _wait_for(
        lambda: (_search_content(qc, kb_id, new_word), _search_content(qc, kb_id, old_word)),
        lambda pair: qr_id in pair[0] and qr_id not in pair[1],
        budget_s=_budget(ctx, 180.0, 30),
        what="the search index following the update",
    )
    assert after[0] == {qr_id}, f"a search for the new word matched {sorted(after[0])!r}, expected only the edit"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
