"""search-quick-responses-pages-return-each-response-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-quick-responses-pages-return-each-response-once"
GROUP = "pagination"
SERVICES = ["wisdom"]

_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")

RESPONSES = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id(value, what: str) -> str:
    """``value`` once it has the documented Wisdom UUID shape; fail naming ``what`` otherwise."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{what} is not a UUID: {value!r}"
    return value


def _until(probe, accept, *, what: str, budget_s: float):
    """Call ``probe`` until ``accept`` holds for its answer; raise naming ``what`` on expiry."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = probe()
        if accept(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchQuickResponses at one result per page walks every match of a name-prefix query: each page
    holds at most one entry, the last carries no nextToken, and no response is repeated or lost.
    """
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-qr-pages-"),
        knowledgeBaseType="QUICK_RESPONSES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _id(kb_id, "knowledgeBaseId")
    _until(lambda: wisdom.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
           lambda s: s == "ACTIVE", what="quick-response knowledge base ACTIVE",
           budget_s=min(120.0, left / 4))

    stem = ctx.unique_name("pg").replace("-", "")[:16].lower()
    written: dict[str, str] = {}
    for n in range(RESPONSES):
        name = f"{stem}-reply{n}"
        qid = wisdom.create_quick_response(
            knowledgeBaseId=kb_id, name=name,
            content={"content": f"Reply {n}: your ticket has been routed to the next agent."},
            tags={"sim2real": CHECK},
        )["quickResponse"]["quickResponseId"]
        ctx.on_cleanup(_teardown(
            lambda q=qid: wisdom.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=q),
            "ResourceNotFoundException"))
        written[_id(qid, "quickResponseId")] = name
    assert len(written) == RESPONSES, (
        f"{RESPONSES} CreateQuickResponse calls returned {len(written)} distinct quickResponseIds")

    query = {"queries": [{"name": "name", "values": [stem], "operator": "CONTAINS_AND_PREFIX"}]}

    def wide():
        try:
            return wisdom.search_quick_responses(knowledgeBaseId=kb_id, searchExpression=query,
                                                 maxResults=100)["results"]
        except ClientError as exc:
            # The search index of a new quick-response knowledge base answers not-found until it exists.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise

    _until(wide, lambda hits: {h["quickResponseId"] for h in hits} == set(written),
           what=f"all {RESPONSES} quick responses found by one search", budget_s=min(240.0, left / 2))

    seen: list[tuple[str, str]] = []
    token = None
    pages = 0
    while True:
        extra = {"nextToken": token} if token else {}
        page = wisdom.search_quick_responses(knowledgeBaseId=kb_id, searchExpression=query,
                                             maxResults=1, **extra)
        pages += 1
        hits = page["results"]
        assert len(hits) <= 1, f"page {pages} at maxResults=1 held {len(hits)} entries"
        seen.extend((h["quickResponseId"], h["name"]) for h in hits)
        token = page.get("nextToken")
        if not token:
            break
        assert isinstance(token, str) and 1 <= len(token) <= 4096, (
            f"page {pages} issued a nextToken outside 1..4096 characters: length {len(token)}")
        assert pages < RESPONSES + 3, f"still issuing nextToken after {pages} pages over {RESPONSES} matches"

    ids = [qid for qid, _ in seen]
    assert len(ids) == len(set(ids)), f"the walk repeated an entry: {len(ids)} entries, {len(set(ids))} distinct"
    assert set(ids) == set(written), (
        f"the walk returned {len(set(ids))} of the {RESPONSES} quick responses written; "
        f"missing {len(set(written) - set(ids))}, extra {len(set(ids) - set(written))}")
    for qid, name in seen:
        assert name == written[qid], f"a paged entry carried name {name!r}, expected {written[qid]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
