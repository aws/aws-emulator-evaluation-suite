"""create-content-upload-from-other-knowledge-base-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-content-upload-from-other-knowledge-base-rejected"
GROUP = "overly-permissive"
SERVICES = ["wisdom"]

_TAG = {"sim2real": "create-content-cross-kb-upload"}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, returning {answer!r}")


def _upload_into(ctx, wisdom, kb_id, body: bytes) -> str:
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(slot["url"])
    resp = requests.put(
        url, data=body, headers={**slot["headersToInclude"], **extra},
        verify=ctx.http_verify, timeout=30,
    )
    assert resp.status_code in (200, 204), f"presigned PUT answered {resp.status_code}: {resp.text[:200]!r}"
    return slot["uploadId"]


def _new_kb(ctx, wisdom, prefix):
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name(prefix), knowledgeBaseType="CUSTOM", tags=_TAG
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda k=kb_id: wisdom.delete_knowledge_base(knowledgeBaseId=k),
                            "ResourceNotFoundException"))
    return kb_id


def _content_names(wisdom, kb_id):
    names = []
    for page in wisdom.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        names.extend(s["name"] for s in page["contentSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An uploadId minted by one knowledge base cannot create content in another: CreateContent
    there is refused and stores nothing, while the same uploadId creates content in its own base.
    """
    wisdom = ctx.client("wisdom")
    home_kb = _new_kb(ctx, wisdom, "sim2real-behav-kbhome-")
    other_kb = _new_kb(ctx, wisdom, "sim2real-behav-kbother-")
    upload_id = _upload_into(ctx, wisdom, home_kb, b"warranty terms body")
    name = ctx.unique_name("sim2real-behav-warranty-")

    code, message = _refusal(
        lambda: wisdom.create_content(knowledgeBaseId=other_kb, name=name, uploadId=upload_id, tags=_TAG)
    )
    assert (code, message) == ("ValidationException", "Invalid Upload Id"), (
        f"CreateContent with another base's uploadId gave {(code, message)!r}"
    )
    stray = _content_names(wisdom, other_kb)
    assert name not in stray, f"the refused content is listed in the other base: {stray!r}"

    content_id = wisdom.create_content(
        knowledgeBaseId=home_kb, name=name, uploadId=upload_id, tags=_TAG
    )["content"]["contentId"]
    ctx.on_cleanup(_gone_ok(
        lambda k=home_kb, c=content_id: wisdom.delete_content(knowledgeBaseId=k, contentId=c),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = wisdom.get_content(knowledgeBaseId=home_kb, contentId=content_id)["content"]["status"]
        if status in ("ACTIVE", "CREATE_FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"the same uploadId in its own base ended {status!r}, expected ACTIVE"
    assert name in _content_names(wisdom, home_kb), "content created in its own base is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
