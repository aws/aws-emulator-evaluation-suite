"""update-content-new-upload-replaces-served-body."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-new-upload-replaces-served-body"
GROUP = "content"
SERVICES = ["qconnect"]

_FIRST = b"Returns are accepted within thirty days of delivery.\n"
_SECOND = b"Returns are accepted within sixty days of delivery, receipt required.\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 90.0):
    """Re-read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _upload(ctx, qc, kb_id: str, body: bytes) -> str:
    slot = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url = ctx.endpoint_url(slot["url"])
    resp = requests.put(url, data=body, headers=dict(slot["headersToInclude"]),
                        verify=ctx.http_verify, timeout=30)
    assert resp.status_code in (200, 204), f"upload PUT answered {resp.status_code}: {resp.text[:200]!r}"
    return slot["uploadId"]


def _download(ctx, url: str) -> bytes:
    resp = requests.get(ctx.endpoint_url(url), verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"content URL answered {resp.status_code}: {resp.text[:200]!r}"
    return resp.content


def _listed(qc, kb_id: str) -> list:
    out = []
    for page in qc.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        out.extend(page["contentSummaries"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateContent with a fresh upload replaces the bytes the content URL serves, advances the
    revision, and the summary and listing carry the new title and metadata.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s == "ACTIVE", "knowledge base ACTIVE")

    name = ctx.unique_name("sim2real-qc-doc-")
    first_upload = _upload(ctx, qc, kb_id, _FIRST)
    content_id = qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=first_upload, title="Return policy",
        metadata={"edition": "first"}, tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
                             "ResourceNotFoundException"))
    before = _wait_for(lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"],
                       lambda c: c["status"] == "ACTIVE", "content ACTIVE")
    served = _download(ctx, before["url"])
    assert served == _FIRST, f"first revision serves {served!r}, expected {_FIRST!r}"

    second_upload = _upload(ctx, qc, kb_id, _SECOND)
    qc.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=before["revisionId"],
        uploadId=second_upload, title="Return policy, revised", metadata={"edition": "second"},
    )

    after = _wait_for(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"],
        lambda c: c["status"] == "ACTIVE" and c["revisionId"] != before["revisionId"],
        "updated content ACTIVE at a new revision",
    )
    served = _wait_for(lambda: _download(ctx, after["url"]), lambda b: b == _SECOND,
                       "the content URL serving the second upload")
    assert served == _SECOND, f"updated content serves {served!r}, expected {_SECOND!r}"
    assert after["title"] == "Return policy, revised", f"title after update is {after['title']!r}"
    assert after["metadata"] == {"edition": "second"}, f"metadata after update is {after['metadata']!r}"
    assert after["name"] == name, f"name changed on update: {after['name']!r} vs {name!r}"

    summary = qc.get_content_summary(knowledgeBaseId=kb_id, contentId=content_id)["contentSummary"]
    assert summary["revisionId"] == after["revisionId"], (
        f"summary revision {summary['revisionId']!r} differs from content revision {after['revisionId']!r}"
    )
    assert (summary["title"], summary["metadata"], summary["status"]) == (
        "Return policy, revised", {"edition": "second"}, "ACTIVE"
    ), f"summary reads {summary['title']!r}, {summary['metadata']!r}, {summary['status']!r}"

    mine = [c for c in _listed(qc, kb_id) if c["contentId"] == content_id]
    assert len(mine) == 1, f"ListContents lists the content {len(mine)} times, expected once"
    assert (mine[0]["title"], mine[0]["revisionId"]) == ("Return policy, revised", after["revisionId"]), (
        f"listing shows title {mine[0]['title']!r} at a revision equal to the current: "
        f"{mine[0]['revisionId'] == after['revisionId']}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
