"""get-content-summary-of-deleted-content-rejected."""
from __future__ import annotations

import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-content-summary-of-deleted-content-rejected"
GROUP = "content"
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
    """After DeleteContent, GetContentSummary of that content is refused with
    ResourceNotFoundException while a sibling content in the same knowledge base still summarizes.
    """
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-kb-summary-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _id(kb_id, "knowledgeBaseId")

    made: dict[str, str] = {}
    for role in ("doomed", "kept"):
        name = ctx.unique_name(f"sim2real-summary-{role}-")
        upload_id = _upload_text(ctx, wisdom, kb_id, f"Notes kept as the {role} article.")
        cid = wisdom.create_content(knowledgeBaseId=kb_id, name=name, uploadId=upload_id,
                                    tags={"sim2real": CHECK})["content"]["contentId"]
        ctx.on_cleanup(_teardown(
            lambda c=cid: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=c),
            "ResourceNotFoundException"))
        made[role] = _id(cid, f"the {role} contentId")

    def summary(cid: str):
        return wisdom.get_content_summary(knowledgeBaseId=kb_id, contentId=cid)["contentSummary"]

    for role, cid in made.items():
        got = _until(lambda c=cid: summary(c), lambda s: s["status"] == "ACTIVE",
                     what=f"{role} content ACTIVE", budget_s=min(240.0, left / 3))
        assert got["contentId"] == cid and got["knowledgeBaseId"] == kb_id, (
            f"the {role} summary names another content or knowledge base: {got['contentId']!r}")

    doomed, kept = made["doomed"], made["kept"]
    assert doomed != kept, "the two CreateContent calls returned the same contentId"
    wisdom.delete_content(knowledgeBaseId=kb_id, contentId=doomed)

    gone = _until(lambda: _outcome(lambda: summary(doomed)), lambda o: o[0] != "ok",
                  what="GetContentSummary of the deleted content refused", budget_s=min(120.0, left / 4))
    assert gone == ("ResourceNotFoundException", "Content does not exist."), (
        f"GetContentSummary of the deleted content answered {gone!r}")

    def listed_ids() -> set[str]:
        pages = wisdom.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id)
        return {c["contentId"] for page in pages for c in page["contentSummaries"]}

    listed = _until(
        listed_ids,
        lambda ids: doomed not in ids,
        what="ListContents without the deleted content", budget_s=min(120.0, left / 4))
    assert kept in listed, f"ListContents dropped the kept content too: {len(listed)} listed"

    still = summary(kept)
    assert still["contentId"] == kept and still["status"] == "ACTIVE", (
        f"the kept content no longer summarizes ACTIVE: status {still['status']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
