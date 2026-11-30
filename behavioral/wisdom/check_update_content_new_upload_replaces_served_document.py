"""update-content-new-upload-replaces-served-document."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-new-upload-replaces-served-document"
GROUP = "data-plane"
SERVICES = ["wisdom"]

_TAG = {"sim2real": "update-content-new-upload"}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _stage_upload(ctx, wisdom, kb_id, body: bytes) -> str:
    """PUT ``body`` to a fresh presigned upload slot and return the slot's upload id."""
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(slot["url"])
    resp = requests.put(
        url, data=body, headers={**slot["headersToInclude"], **extra},
        verify=ctx.http_verify, timeout=30,
    )
    assert resp.status_code in (200, 204), f"presigned PUT answered {resp.status_code}: {resp.text[:200]!r}"
    return slot["uploadId"]


def _settled(wisdom, kb_id, content_id, not_revision=None, budget_s=120.0):
    """GetContent once the content is ACTIVE (and, if given, past revision ``not_revision``)."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if last["status"] in ("CREATE_FAILED", "UPDATE_FAILED"):
            break
        if last["status"] == "ACTIVE" and last["revisionId"] != not_revision:
            return last
        time.sleep(2)
    raise AssertionError(
        f"content did not settle ACTIVE at a new revision; last status {last and last['status']!r}"
    )


def _download(ctx, url: str) -> bytes:
    target, extra = ctx.endpoint_route(url)
    resp = requests.get(target, headers=extra, verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"content URL answered {resp.status_code}: {resp.text[:200]!r}"
    return resp.content


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateContent with a new uploadId swaps the stored document: the URL GetContent serves then
    returns the second upload's bytes, the revision changes and the name and title are kept.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kbupd-"), knowledgeBaseType="CUSTOM", tags=_TAG
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda k=kb_id: wisdom.delete_knowledge_base(knowledgeBaseId=k),
                            "ResourceNotFoundException"))

    first_body = b"Returns are accepted within 30 days of delivery."
    second_body = b"Returns are accepted within 45 days of delivery, receipt required."
    name = ctx.unique_name("sim2real-behav-policy-")
    created = wisdom.create_content(
        knowledgeBaseId=kb_id, name=name, title="Return policy",
        uploadId=_stage_upload(ctx, wisdom, kb_id, first_body), tags=_TAG,
    )["content"]
    content_id = created["contentId"]
    ctx.on_cleanup(_gone_ok(
        lambda k=kb_id, c=content_id: wisdom.delete_content(knowledgeBaseId=k, contentId=c),
        "ResourceNotFoundException"))

    before = _settled(wisdom, kb_id, content_id)
    served = _download(ctx, before["url"])
    assert served == first_body, f"first revision served {served!r}, expected {first_body!r}"

    wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id,
        uploadId=_stage_upload(ctx, wisdom, kb_id, second_body),
    )
    after = _settled(wisdom, kb_id, content_id, not_revision=before["revisionId"])
    served = _download(ctx, after["url"])
    assert served == second_body, f"after the update the URL served {served!r}, expected {second_body!r}"
    assert after["name"] == name, f"name changed to {after['name']!r}, expected {name!r}"
    assert after["title"] == "Return policy", f"title changed to {after['title']!r}"
    assert after["contentType"] == "text/plain", f"contentType became {after['contentType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
