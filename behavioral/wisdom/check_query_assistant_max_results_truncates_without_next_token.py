"""query-assistant-max-results-truncates-without-next-token."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-assistant-max-results-truncates-without-next-token"
GROUP = "pagination"
SERVICES = ["wisdom"]

_LABEL = {"sim2real": "query-assistant-truncation"}
_TOPIC = "lighthouse"
_BODIES = (
    b"The lighthouse keeper logs the lamp hours every night.",
    b"Lighthouse lenses are cleaned before each storm season.",
    b"A lighthouse foghorn sounds twice a minute in heavy fog.",
)
# Indexing an uploaded document for QueryAssistant takes minutes, not seconds.
_budget_s = 600.0


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _upload(ctx, wisdom, kb_id: str, body: bytes) -> str:
    """Upload ``body`` through the presigned URL StartContentUpload returns; the upload id."""
    up = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    resp = requests.put(
        ctx.endpoint_url(up["url"]),
        data=body,
        headers=up.get("headersToInclude") or {},
        verify=ctx.http_verify,
        timeout=30,
    )
    assert resp.status_code in (200, 204), f"presigned PUT answered {resp.status_code}: {resp.text[:300]!r}"
    return up["uploadId"]


def _query(wisdom, assistant_id: str, **kwargs) -> dict | None:
    """One QueryAssistant page, or None while the assistant's index is not yet serving."""
    try:
        return wisdom.query_assistant(assistantId=assistant_id, queryText=_TOPIC, **kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _content_ids(page: dict) -> list[str]:
    return [r["document"]["contentReference"]["contentId"] for r in page["results"]]


def _reserve_budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """QueryAssistant with maxResults=1 returns one of the matching documents and no nextToken, while
    the same query with room for all of them returns every matching document.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-qpkb-"), knowledgeBaseType="CUSTOM", tags=_LABEL
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    assistant_id = wisdom.create_assistant(name=ctx.unique_name("sim2real-qpas-"), type="AGENT", tags=_LABEL)[
        "assistant"
    ]["assistantId"]
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    assoc_id = wisdom.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags=_LABEL,
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: wisdom.delete_assistant_association(assistantId=assistant_id, assistantAssociationId=assoc_id),
            "ResourceNotFoundException",
        )
    )

    written = set()
    for body in _BODIES:
        upload_id = _upload(ctx, wisdom, kb_id, body)
        cid = wisdom.create_content(
            knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-qpdoc-"), uploadId=upload_id, tags=_LABEL
        )["content"]["contentId"]
        ctx.on_cleanup(
            _teardown(
                lambda c=cid: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=c),
                "ResourceNotFoundException",
            )
        )
        written.add(cid)

    # Poll one wide page until the index serves every document, backing off from 2 s.
    timeout_s = _reserve_budget_s(ctx, _budget_s, 60.0)
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        page = _query(wisdom, assistant_id, maxResults=100)
        seen = set(_content_ids(page)) if page else set()
        assert seen <= written, f"the query returned documents this knowledge base never held: {seen!r}"
        if seen == written:
            break
        if time.monotonic() > deadline:
            if timeout_s < _budget_s:
                raise TimeoutError(
                    "the query did not serve every document: the run budget ended first; not graded"
                )
            raise AssertionError(f"the query served {len(seen)} of {len(written)} documents before its wait ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    assert "nextToken" not in page, "the query returning every document still carried a nextToken"

    narrow = wisdom.query_assistant(assistantId=assistant_id, queryText=_TOPIC, maxResults=1)
    narrow_ids = _content_ids(narrow)
    assert len(narrow_ids) == 1, f"maxResults=1 returned {len(narrow_ids)} results, expected 1"
    assert narrow_ids[0] in written, f"maxResults=1 returned a document never written: {narrow_ids!r}"
    assert "nextToken" not in narrow, "maxResults=1 carried a nextToken although more documents matched"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
