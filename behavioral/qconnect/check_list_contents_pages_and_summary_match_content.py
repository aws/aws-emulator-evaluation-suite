"""list-contents-pages-and-summary-match-content."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contents-pages-and-summary-match-content"
GROUP = "content"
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


def _settle(read, *, budget_s: float, what: str) -> str:
    """Poll a status reader until it leaves its in-progress states."""
    deadline = time.monotonic() + budget_s
    status = read()
    while status.endswith("_IN_PROGRESS") and time.monotonic() < deadline:
        time.sleep(2)
        status = read()
    assert status == "ACTIVE", f"{what} settled in {status!r}, expected 'ACTIVE'"
    return status


def _add_document(ctx, qc, kb_id: str, title: str, text: bytes) -> str:
    slot = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, route = ctx.endpoint_route(slot["url"])
    req = urllib.request.Request(url, data=text, method="PUT", headers={**slot["headersToInclude"], **route})
    with urllib.request.urlopen(req, timeout=30) as resp:
        assert resp.status == 200, f"the upload PUT answered {resp.status}"
    content_id = qc.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-qc-doc-"),
        title=title,
        uploadId=slot["uploadId"],
        metadata={"shelf": title},
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id), "ResourceNotFoundException")
    )
    return content_id


def _page_one_at_a_time(qc, kb_id: str) -> list:
    """Every content id ListContents yields when each page holds at most one item."""
    seen, token = [], None
    for _ in range(10):
        page = qc.list_contents(knowledgeBaseId=kb_id, maxResults=1, **({"nextToken": token} if token else {}))
        assert len(page["contentSummaries"]) <= 1, f"maxResults=1 returned {len(page['contentSummaries'])} items"
        seen += [s["contentId"] for s in page["contentSummaries"]]
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError(f"paging did not end after 10 pages; saw {seen!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ListContents one item per page yields every uploaded document once, GetContentSummary agrees
    with GetContent on title, revision and metadata, and a deleted document is refused and unlisted.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-list-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    _settle(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        budget_s=_budget(ctx, 120.0, 30),
        what="the knowledge base",
    )

    docs = {
        _add_document(ctx, qc, kb_id, "returns", b"Items may be returned within thirty days."): "returns",
        _add_document(ctx, qc, kb_id, "warranty", b"Hardware carries a one year warranty."): "warranty",
    }
    for cid in docs:
        _settle(
            lambda cid=cid: qc.get_content(knowledgeBaseId=kb_id, contentId=cid)["content"]["status"],
            budget_s=_budget(ctx, 120.0, 30),
            what=f"content {cid}",
        )

    deadline = time.monotonic() + _budget(ctx, 120.0, 30)
    seen = _page_one_at_a_time(qc, kb_id)
    while sorted(seen) != sorted(docs) and time.monotonic() < deadline:
        time.sleep(2)
        seen = _page_one_at_a_time(qc, kb_id)
    assert sorted(seen) == sorted(docs), f"paging yielded {seen!r}, expected each of {sorted(docs)!r} once"

    for cid, title in docs.items():
        full = qc.get_content(knowledgeBaseId=kb_id, contentId=cid)["content"]
        summary = qc.get_content_summary(knowledgeBaseId=kb_id, contentId=cid)["contentSummary"]
        for k in ("revisionId", "status", "contentType"):
            assert isinstance(full.get(k), str) and full[k], f"GetContent {k} for {title!r} is {full.get(k)!r}"
        assert full["status"] == "ACTIVE", f"GetContent status for {title!r} is {full['status']!r}"
        assert full["contentType"] == "text/plain", f"GetContent contentType for {title!r} is {full['contentType']!r}"
        pairs = {k: (summary.get(k), full.get(k)) for k in ("title", "revisionId", "metadata", "status", "contentType")}
        assert all(a == b for a, b in pairs.values()), f"summary and content disagree for {title!r}: {pairs!r}"
        assert summary["title"] == title, f"summary title {summary['title']!r}, expected {title!r}"
        assert summary["metadata"] == {"shelf": title}, f"summary metadata {summary['metadata']!r}"

    gone = next(iter(docs))
    qc.delete_content(knowledgeBaseId=kb_id, contentId=gone)
    got = _refusal(lambda: qc.get_content_summary(knowledgeBaseId=kb_id, contentId=gone))
    assert got == ("ResourceNotFoundException", "Content does not exist."), f"summary of a deleted document: {got!r}"
    got = _refusal(lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=gone))
    assert got == ("ResourceNotFoundException", "Content does not exist."), f"GetContent of a deleted document: {got!r}"
    kept = [cid for cid in docs if cid != gone]
    deadline = time.monotonic() + _budget(ctx, 60.0, 30)
    seen = _page_one_at_a_time(qc, kb_id)
    while sorted(seen) != kept and time.monotonic() < deadline:
        time.sleep(2)
        seen = _page_one_at_a_time(qc, kb_id)
    assert sorted(seen) == kept, f"after the delete paging yielded {len(seen)} id(s), expected only the kept document"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
