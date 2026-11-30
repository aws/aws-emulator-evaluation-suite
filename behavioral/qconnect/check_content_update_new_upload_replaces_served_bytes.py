"""content-update-new-upload-replaces-served-bytes."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-update-new-upload-replaces-served-bytes"
GROUP = "content"
SERVICES = ["qconnect"]

_FIRST = b"Store hours: Monday to Friday, nine to five.\n"
_SECOND = b"Store hours: every day, eight to eight.\n"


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


def _upload(ctx, qc, kb_id: str, payload: bytes) -> str:
    """Stage ``payload`` through a presigned upload and return its upload id."""
    slot = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    resp = requests.put(
        ctx.endpoint_url(slot["url"]),
        data=payload,
        headers=dict(slot.get("headersToInclude") or {}),
        timeout=30,
        verify=ctx.http_verify,
    )
    assert 200 <= resp.status_code < 300, f"presigned upload answered {resp.status_code}: {resp.text[:200]!r}"
    return slot["uploadId"]


def _served(ctx, url: str) -> bytes:
    resp = requests.get(ctx.endpoint_url(url), timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"content url answered {resp.status_code}: {resp.text[:200]!r}"
    return resp.content


def _content(qc, kb_id: str, content_id: str) -> dict:
    return qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]


def _settled(content: dict) -> bool:
    if content["status"].endswith("_FAILED"):
        raise AssertionError(f"content reached {content['status']!r}")
    return content["status"] == "ACTIVE"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Updating content with a new upload mints a new revision whose download URL serves the new
    bytes, and the summary and listing report that same revision and title.
    """
    qc = ctx.client("qconnect")
    kb_name = ctx.unique_name("sim2real-behav-qc-rev-kb-")
    content_name = ctx.unique_name("sim2real-behav-qc-rev-doc-")

    kb_id = qc.create_knowledge_base(
        name=kb_name, knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )

    first_upload = _upload(ctx, qc, kb_id, _FIRST)
    content_id = qc.create_content(
        knowledgeBaseId=kb_id, name=content_name, title="Opening hours", uploadId=first_upload,
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id), "ResourceNotFoundException")
    )
    first = _wait_for(lambda: _content(qc, kb_id, content_id), _settled, "first revision ACTIVE")
    first_revision = first["revisionId"]
    assert _served(ctx, first["url"]) == _FIRST, "the first revision's url did not serve the first upload"

    second_upload = _upload(ctx, qc, kb_id, _SECOND)
    updated = qc.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=first_revision,
        uploadId=second_upload, title="Opening hours, revised",
    )["content"]
    assert updated["revisionId"] != first_revision, (
        f"UpdateContent with a new upload kept revision {first_revision!r}"
    )
    second = _wait_for(
        lambda: _content(qc, kb_id, content_id),
        lambda c: c["revisionId"] == updated["revisionId"] and _settled(c),
        "second revision ACTIVE",
    )
    assert second["title"] == "Opening hours, revised", f"title after update is {second['title']!r}"
    body = _served(ctx, second["url"])
    assert body == _SECOND, f"after the update the content url served {body!r}, expected {_SECOND!r}"

    summary = qc.get_content_summary(knowledgeBaseId=kb_id, contentId=content_id)["contentSummary"]
    assert (summary["revisionId"], summary["title"], summary["name"]) == (
        second["revisionId"], "Opening hours, revised", content_name,
    ), f"GetContentSummary disagrees with GetContent: {summary!r}"

    listed = {
        c["contentId"]: c
        for page in qc.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id)
        for c in page["contentSummaries"]
    }
    assert set(listed) == {content_id}, f"ListContents on the check's own knowledge base held {sorted(listed)!r}"
    assert listed[content_id]["revisionId"] == second["revisionId"], (
        f"ListContents reports revision {listed[content_id]['revisionId']!r}, GetContent {second['revisionId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
