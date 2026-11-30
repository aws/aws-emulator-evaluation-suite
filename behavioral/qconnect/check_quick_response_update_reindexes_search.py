"""quick-response-update-reindexes-search."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "quick-response-update-reindexes-search"
GROUP = "quick-responses"
SERVICES = ["qconnect"]

_PLAIN = "application/x.quickresponse;format=plain"


def _gone_ok(undo, *codes: str):
    """Cleanup wrapper: only the resource's own not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _wait_for(read, done, what: str, *, budget_s: float = 120.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _hits(qc, kb_id: str, word: str) -> dict:
    """Quick responses whose content contains ``word``, keyed by id."""
    query = {"name": "content", "values": [word], "operator": "CONTAINS", "allowFuzziness": False}
    found = {}
    token = None
    for _ in range(10):
        kwargs = {"knowledgeBaseId": kb_id, "searchExpression": {"queries": [query]}}
        if token:
            kwargs["nextToken"] = token
        try:
            page = qc.search_quick_responses(**kwargs)
        except ClientError as exc:
            # A new knowledge base's search index answers this until it has been built.
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) == ("ResourceNotFoundException", "Resource not found for search"):
                return {}
            raise
        for r in page["results"]:
            found[r["quickResponseId"]] = r
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("SearchQuickResponses kept returning a nextToken after 10 pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateQuickResponse changes name and content, search by the new content finds it under
    the new name, and search by the old content stops finding it.
    """
    qc = ctx.client("qconnect")
    kb_name = ctx.unique_name("sim2real-behav-qc-qrs-kb-")
    old_name = ctx.unique_name("sim2real-behav-qc-qrs-a-")
    new_name = ctx.unique_name("sim2real-behav-qc-qrs-b-")
    old_word = "kw" + secrets.token_hex(6)
    new_word = "kw" + secrets.token_hex(6)

    kb_id = qc.create_knowledge_base(
        name=kb_name, knowledgeBaseType="QUICK_RESPONSES", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )

    qr_id = qc.create_quick_response(
        knowledgeBaseId=kb_id, name=old_name, contentType=_PLAIN,
        content={"content": f"Thanks for waiting, reference {old_word}."}, tags={"sim2real": CHECK},
    )["quickResponse"]["quickResponseId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id),
            "ResourceNotFoundException",
        )
    )
    before = _wait_for(lambda: _hits(qc, kb_id, old_word), lambda h: qr_id in h, "search hit on the original content")
    assert before[qr_id]["name"] == old_name, f"search named the new quick response {before[qr_id]['name']!r}"

    qc.update_quick_response(
        knowledgeBaseId=kb_id, quickResponseId=qr_id, name=new_name,
        content={"content": f"Thanks for your patience, reference {new_word}."},
    )
    stored = qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id)["quickResponse"]
    assert stored["name"] == new_name, f"GetQuickResponse after the update names it {stored['name']!r}"

    after = _wait_for(lambda: _hits(qc, kb_id, new_word), lambda h: qr_id in h, "search hit on the updated content")
    hit = after[qr_id]
    assert hit["name"] == new_name, f"search by the new content returned name {hit['name']!r}, expected {new_name!r}"
    assert new_word in hit["contents"]["plainText"]["content"], (
        f"search result contents are {hit['contents']!r}, missing the updated text"
    )
    _wait_for(lambda: _hits(qc, kb_id, old_word), lambda h: qr_id not in h, "old content dropped from search")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
