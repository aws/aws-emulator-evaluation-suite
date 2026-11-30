"""query-assistant-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-assistant-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["wisdom"]

_LABEL = {"sim2real": "query-assistant-token"}
_TOPIC = "orchard"
# Well-formed by the model (1-2048 characters) but never handed out by QueryAssistant.
_FORGED_TOKEN = base64.b64encode(b"second-page-of-a-query-never-run").decode()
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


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


def _served(wisdom, assistant_id: str) -> list[str]:
    """Content ids the token-free query returns; empty while the assistant's index is not serving."""
    try:
        page = wisdom.query_assistant(assistantId=assistant_id, queryText=_TOPIC, maxResults=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [r["document"]["contentReference"]["contentId"] for r in page["results"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """QueryAssistant refuses a nextToken it never issued with ValidationException, while the same
    query without the token returns the assistant's indexed document.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-qtkb-"), knowledgeBaseType="CUSTOM", tags=_LABEL
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    assistant_id = wisdom.create_assistant(name=ctx.unique_name("sim2real-qtas-"), type="AGENT", tags=_LABEL)[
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
    upload_id = _upload(ctx, wisdom, kb_id, b"The orchard is pruned in late winter before the buds open.")
    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-qtdoc-"), uploadId=upload_id, tags=_LABEL
    )["content"]["contentId"]
    ctx.on_cleanup(
        _teardown(
            lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )

    # Poll the token-free query until the index serves the document, backing off from 2 s.
    deadline = time.monotonic() + min(_budget_s, ctx.time_left() - 60)
    pause = 2.0
    while True:
        served = _served(wisdom, assistant_id)
        if served == [content_id]:
            break
        assert not served, f"the query returned {served!r}, expected only {content_id!r}"
        if time.monotonic() > deadline:
            raise AssertionError("the token-free query never served the document it was written with")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    got = _refusal(
        lambda: wisdom.query_assistant(
            assistantId=assistant_id, queryText=_TOPIC, maxResults=10, nextToken=_FORGED_TOKEN
        )
    )
    assert got == ("ValidationException", ""), f"a forged nextToken answered {got!r}"

    after = _served(wisdom, assistant_id)
    assert after == [content_id], f"after the refusal the query returned {after!r}, expected {content_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
