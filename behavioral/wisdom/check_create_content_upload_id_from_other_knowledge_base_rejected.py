"""create-content-upload-id-from-other-knowledge-base-rejected."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-content-upload-id-from-other-knowledge-base-rejected"
GROUP = "content"
SERVICES = ["wisdom"]

_BODY = b"Reset a forgotten password from the account settings page.\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError ``fn`` raises; an acceptance fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {accepted!r}")


def _custom_kb(ctx, wisdom, label: str) -> str:
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name(f"sim2real-behav-{label}-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    return kb_id


def _put_upload(ctx, wisdom, kb_id: str, data: bytes) -> str:
    """Upload ``data`` as text/plain through the presigned URL; return its upload id."""
    up = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(up["url"])
    req = urllib.request.Request(url, data=data, method="PUT",
                                 headers={**up["headersToInclude"], **extra})
    with urllib.request.urlopen(req, timeout=30) as resp:
        assert resp.status == 200, f"upload PUT answered {resp.status}, expected 200"
    return up["uploadId"]


def _names_in(wisdom, kb_id: str) -> set[str]:
    names: set[str] = set()
    for page in wisdom.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        names.update(c["name"] for c in page["contentSummaries"])
    return names


def _active(wisdom, kb_id: str, content_id: str, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            return content
        if time.monotonic() > deadline:
            raise AssertionError(f"content still {content['status']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An upload id is bound to the knowledge base that issued it: CreateContent in another
    knowledge base refuses it and creates nothing, while the issuing one serves its bytes.
    """
    wisdom = ctx.client("wisdom")
    issuing = _custom_kb(ctx, wisdom, "upown")
    other = _custom_kb(ctx, wisdom, "upother")
    upload_id = _put_upload(ctx, wisdom, issuing, _BODY)

    refused_name = ctx.unique_name("sim2real-behav-foreign-")
    got = _refusal(lambda: wisdom.create_content(
        knowledgeBaseId=other, name=refused_name, uploadId=upload_id))
    assert got == ("ValidationException", "Invalid Upload Id"), (
        f"expected ('ValidationException', 'Invalid Upload Id') for another knowledge base's "
        f"upload id, got {got!r}"
    )
    assert refused_name not in _names_in(wisdom, other), (
        "the refused CreateContent still left a content in the other knowledge base"
    )

    kept_name = ctx.unique_name("sim2real-behav-own-")
    created = wisdom.create_content(knowledgeBaseId=issuing, name=kept_name, uploadId=upload_id)
    content_id = created["content"]["contentId"]
    ctx.on_cleanup(_teardown(
        lambda: wisdom.delete_content(knowledgeBaseId=issuing, contentId=content_id),
        "ResourceNotFoundException"))
    content = _active(wisdom, issuing, content_id)
    assert content["status"] == "ACTIVE", f"own-knowledge-base content ended {content['status']!r}"
    url, extra = ctx.endpoint_route(content["url"])
    with urllib.request.urlopen(urllib.request.Request(url, headers=extra), timeout=30) as resp:
        served = resp.read()
    assert served == _BODY, f"the issuing knowledge base served {served[:80]!r}, not the upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
