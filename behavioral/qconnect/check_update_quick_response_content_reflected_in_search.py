"""update-quick-response-content-reflected-in-search."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-quick-response-content-reflected-in-search"
GROUP = "quick-responses"
SERVICES = ["qconnect"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _hits(qc, kb_id: str, term: str):
    """Ids of the quick responses whose content contains ``term``; None before the index exists."""
    found = set()
    kwargs = {"knowledgeBaseId": kb_id,
              "searchExpression": {"queries": [{"name": "content", "values": [term], "operator": "CONTAINS",
                                                 "allowFuzziness": False}]}}
    while True:
        try:
            page = qc.search_quick_responses(**kwargs)
        except ClientError as exc:
            # A new knowledge base answers ResourceNotFoundException until its search index exists.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        found.update(r["quickResponseId"] for r in page["results"])
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateQuickResponse replaces the content that GetQuickResponse returns, and search by
    content follows: the new wording finds the response and the replaced wording no longer does.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"), knowledgeBaseType="QUICK_RESPONSES", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s == "ACTIVE", "knowledge base ACTIVE")

    old_word = "kiwi" + uuid.uuid4().hex[:10]
    new_word = "mango" + uuid.uuid4().hex[:10]
    qr_id = qc.create_quick_response(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-qc-qr-"),
        content={"content": f"Your {old_word} order ships tomorrow."}, tags={"sim2real": CHECK},
    )["quickResponse"]["quickResponseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id)["quickResponse"]["status"],
              lambda s: s == "CREATED", "quick response CREATED")
    _wait_for(lambda: _hits(qc, kb_id, old_word), lambda ids: ids is not None and qr_id in ids,
              "search by the original wording to find the quick response")

    new_text = f"Your {new_word} order ships today."
    qc.update_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id, content={"content": new_text},
                             description="Shipping notice")
    current = _wait_for(
        lambda: qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id)["quickResponse"],
        lambda q: q["status"] == "CREATED" and q["contents"]["plainText"]["content"] == new_text,
        "the updated content on GetQuickResponse",
    )
    assert current["description"] == "Shipping notice", f"description after update is {current.get('description')!r}"

    found = _wait_for(lambda: _hits(qc, kb_id, new_word), lambda ids: ids is not None and qr_id in ids,
                      "search by the new wording to find the quick response")
    assert found == {qr_id}, f"search by the new wording returned {len(found)} result(s), expected only ours"
    stale = _wait_for(lambda: _hits(qc, kb_id, old_word), lambda ids: ids is not None and qr_id not in ids,
                      "search by the replaced wording to stop matching")
    assert stale == set(), f"search by the replaced wording still returned {len(stale)} result(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
