"""search-content-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["qconnect"]

_UNISSUED = "c2VhcmNoLXBhZ2UtdGhhdC13YXMtbmV2ZXItc2VydmVk"
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises with the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _await(read, ok, label: str, budget_s: float = 90.0):
    """Read until ``ok(value)``; raise with the last value when the budget is spent."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: still {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """SearchContent refuses a nextToken it never issued with ValidationException, while the same
    search without the token finds the knowledge base's content before and after the refusal.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-sctok-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    assert _UUID.fullmatch(kb_id), "CreateKnowledgeBase returned a knowledgeBaseId that is not a UUID"
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _await(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base status",
    )

    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    put = requests.put(
        ctx.endpoint_url(upload["url"]),
        data=b"Returns are accepted within thirty days of delivery.",
        headers=dict(upload["headersToInclude"]),
        verify=ctx.http_verify,
        timeout=30,
    )
    assert put.status_code == 200, f"uploading the document answered HTTP {put.status_code}"

    doc_name = ctx.unique_name("sim2real-qc-sctok-doc-")
    content_id = qc.create_content(
        knowledgeBaseId=kb_id, name=doc_name, uploadId=upload["uploadId"], tags={"sim2real": CHECK}
    )["content"]["contentId"]
    assert _UUID.fullmatch(content_id), "CreateContent returned a contentId that is not a UUID"
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id), "ResourceNotFoundException"
        )
    )
    _await(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]["status"],
        lambda s: s == "ACTIVE",
        "content status",
    )

    by_name = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": doc_name}]}

    def _found():
        return [
            c["contentId"]
            for c in qc.search_content(knowledgeBaseId=kb_id, searchExpression=by_name, maxResults=10)[
                "contentSummaries"
            ]
        ]

    before = _await(_found, lambda ids: content_id in ids, "searching for the document by name")
    assert before == [content_id], f"a search by its unique name found {len(before)} documents, expected 1"

    got = _refused(
        lambda: qc.search_content(
            knowledgeBaseId=kb_id, searchExpression=by_name, maxResults=10, nextToken=_UNISSUED
        )
    )
    assert got == ("ValidationException", "Invalid parameter"), f"an unissued nextToken was answered with {got!r}"

    after = _found()
    assert after == [content_id], f"after the refusal the same search found {len(after)} documents, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
