"""list-contents-of-deleted-knowledge-base-rejected."""
from __future__ import annotations

import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contents-of-deleted-knowledge-base-rejected"
GROUP = "knowledge-base"
SERVICES = ["wisdom"]

_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id(value, what: str) -> str:
    """``value`` once it has the documented Wisdom UUID shape; fail naming ``what`` otherwise."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{what} is not a UUID: {value!r}"
    return value


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _until(probe, accept, *, what: str, budget_s: float):
    """Call ``probe`` until ``accept`` holds for its answer; raise naming ``what`` on expiry."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = probe()
        if accept(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2)


def _outcome(call):
    """``("ok", answer)`` when ``call`` succeeds, else ``(code, message)`` of its ClientError."""
    try:
        return "ok", call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


def _upload_text(ctx, wisdom, kb_id: str, text: str) -> str:
    """PUT ``text`` to the knowledge base's presigned upload URL and return the upload id."""
    grant = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    upload_id = grant["uploadId"]
    assert isinstance(upload_id, str) and 1 <= len(upload_id) <= 1200, (
        f"uploadId is not a non-empty token: {upload_id!r}")
    target, extra = ctx.endpoint_route(grant["url"])
    request = urllib.request.Request(
        target, data=text.encode(), method="PUT",
        headers={**grant.get("headersToInclude", {}), **extra})
    with urllib.request.urlopen(request, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert 200 <= resp.status < 300, f"the presigned PUT answered HTTP {resp.status}"
    return upload_id


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """ListContents lists the content of a live knowledge base; once that knowledge base is deleted,
    ListContents for it is refused with ResourceNotFoundException, and so is GetContent of its content.
    """
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-kb-dropped-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _id(kb_id, "knowledgeBaseId")

    name = ctx.unique_name("sim2real-dropped-doc-")
    upload_id = _upload_text(ctx, wisdom, kb_id, "Steps to request a parking permit.")
    cid = wisdom.create_content(knowledgeBaseId=kb_id, name=name, uploadId=upload_id,
                                tags={"sim2real": CHECK})["content"]["contentId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=cid),
                             "ResourceNotFoundException"))
    _id(cid, "contentId")

    def listing():
        pages = wisdom.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id)
        return [c for page in pages for c in page["contentSummaries"]]

    before = _until(listing, lambda items: any(c["contentId"] == cid for c in items),
                    what="ListContents listing the written content", budget_s=min(180.0, left / 3))
    assert [(c["contentId"], c["name"]) for c in before] == [(cid, name)], (
        f"the live knowledge base listed {len(before)} entries, expected only the written content")

    wisdom.delete_knowledge_base(knowledgeBaseId=kb_id)

    refused = _until(lambda: _outcome(listing), lambda o: o[0] != "ok",
                     what="ListContents of the deleted knowledge base refused",
                     budget_s=min(180.0, left / 3))
    assert refused == ("ResourceNotFoundException", "Knowledge Base does not exist."), (
        f"ListContents of the deleted knowledge base answered {refused!r}")

    content = _outcome(lambda: wisdom.get_content(knowledgeBaseId=kb_id, contentId=cid))
    assert content == ("ResourceNotFoundException", "Knowledge Base does not exist."), (
        f"GetContent under the deleted knowledge base answered {content!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
