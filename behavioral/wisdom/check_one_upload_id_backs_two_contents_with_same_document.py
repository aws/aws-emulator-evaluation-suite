"""one-upload-id-backs-two-contents-with-same-document."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-upload-id-backs-two-contents-with-same-document"
GROUP = "data-plane"
SERVICES = ["wisdom"]

_TAG = {"sim2real": "one-upload-two-contents"}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _send_document(ctx, wisdom, kb_id, body: bytes) -> str:
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(slot["url"])
    resp = requests.put(
        url, data=body, headers={**slot["headersToInclude"], **extra},
        verify=ctx.http_verify, timeout=30,
    )
    assert resp.status_code in (200, 204), f"presigned PUT answered {resp.status_code}: {resp.text[:200]!r}"
    return slot["uploadId"]


def _make(ctx, wisdom, kb_id, name, upload_id):
    cid = wisdom.create_content(knowledgeBaseId=kb_id, name=name, uploadId=upload_id, tags=_TAG)[
        "content"]["contentId"]
    ctx.on_cleanup(_gone_ok(
        lambda k=kb_id, c=cid: wisdom.delete_content(knowledgeBaseId=k, contentId=c),
        "ResourceNotFoundException"))
    return cid


def _active(wisdom, kb_id, cid, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    item = None
    while time.monotonic() < deadline:
        item = wisdom.get_content(knowledgeBaseId=kb_id, contentId=cid)["content"]
        if item["status"] in ("ACTIVE", "CREATE_FAILED"):
            break
        time.sleep(2)
    assert item["status"] == "ACTIVE", f"content ended {item['status']!r}, expected ACTIVE"
    return item


def _fetch(ctx, url: str) -> bytes:
    target, extra = ctx.endpoint_route(url)
    resp = requests.get(target, headers=extra, verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"content URL answered {resp.status_code}: {resp.text[:200]!r}"
    return resp.content


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """One uploaded document can back two contents: a second CreateContent reusing the uploadId
    under a new name succeeds, both are distinct ACTIVE contents and both serve the uploaded bytes.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kbshare-"), knowledgeBaseType="CUSTOM", tags=_TAG
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda k=kb_id: wisdom.delete_knowledge_base(knowledgeBaseId=k),
                            "ResourceNotFoundException"))

    document = b"Orders ship within two business days."
    upload_id = _send_document(ctx, wisdom, kb_id, document)
    name_a = ctx.unique_name("sim2real-behav-ship-")
    name_b = ctx.unique_name("sim2real-behav-shipcopy-")
    first = _active(wisdom, kb_id, _make(ctx, wisdom, kb_id, name_a, upload_id))
    second = _active(wisdom, kb_id, _make(ctx, wisdom, kb_id, name_b, upload_id))

    assert first["contentId"] != second["contentId"], "both creates returned the same contentId"
    assert (first["name"], second["name"]) == (name_a, name_b), (
        f"names read back as {(first['name'], second['name'])!r}"
    )
    for label, item in (("first", first), ("second", second)):
        served = _fetch(ctx, item["url"])
        assert served == document, f"the {label} content served {served!r}, expected {document!r}"

    listed = set()
    for page in wisdom.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        listed.update(s["contentId"] for s in page["contentSummaries"])
    assert {first["contentId"], second["contentId"]} <= listed, f"ListContents holds {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
