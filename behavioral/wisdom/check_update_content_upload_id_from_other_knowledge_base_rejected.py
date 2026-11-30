"""update-content-upload-id-from-other-knowledge-base-rejected."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-upload-id-from-other-knowledge-base-rejected"
GROUP = "content"
SERVICES = ["wisdom"]

_ORIGINAL = b"Live chat is staffed from 08:00 to 20:00 on weekdays.\n"
_FOREIGN = b"Live chat is closed on public holidays.\n"
_LOCAL = b"Live chat is staffed from 07:00 to 22:00 every day.\n"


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


def _kb(ctx, wisdom, label: str) -> str:
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name(f"sim2real-behav-{label}-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    return kb_id


def _stage(ctx, wisdom, kb_id: str, data: bytes) -> str:
    """PUT ``data`` through a presigned upload URL of ``kb_id``; return the upload id."""
    up = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    target, extra = ctx.endpoint_route(up["url"])
    req = urllib.request.Request(target, data=data, method="PUT",
                                 headers={**up["headersToInclude"], **extra})
    with urllib.request.urlopen(req, timeout=30) as resp:
        assert resp.status == 200, f"upload PUT answered {resp.status}, expected 200"
    return up["uploadId"]


def _ready(wisdom, kb_id: str, content_id: str, not_revision: str | None,
           budget_s: float = 90.0) -> dict:
    """GetContent until ACTIVE on a revision other than ``not_revision``."""
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE" and content["revisionId"] != not_revision:
            return content
        if time.monotonic() > deadline:
            raise AssertionError(f"content not ACTIVE on a new revision in {budget_s}s")
        time.sleep(2)


def _bytes_at(ctx, url: str) -> bytes:
    target, extra = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(target, headers=extra), timeout=30) as resp:
        return resp.read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateContent refuses an upload id another knowledge base issued and leaves the content's
    revision and served bytes as they were; an upload id of its own knowledge base then applies.
    """
    wisdom = ctx.client("wisdom")
    home = _kb(ctx, wisdom, "chathome")
    elsewhere = _kb(ctx, wisdom, "chatelse")

    content_id = wisdom.create_content(
        knowledgeBaseId=home, name=ctx.unique_name("sim2real-behav-hours-"),
        uploadId=_stage(ctx, wisdom, home, _ORIGINAL),
    )["content"]["contentId"]
    ctx.on_cleanup(_teardown(
        lambda: wisdom.delete_content(knowledgeBaseId=home, contentId=content_id),
        "ResourceNotFoundException"))
    start = _ready(wisdom, home, content_id, None)

    foreign_upload = _stage(ctx, wisdom, elsewhere, _FOREIGN)
    got = _refusal(lambda: wisdom.update_content(
        knowledgeBaseId=home, contentId=content_id, revisionId=start["revisionId"],
        uploadId=foreign_upload))
    assert got == ("ValidationException", "Invalid Upload Id"), (
        f"expected ('ValidationException', 'Invalid Upload Id') for another knowledge base's "
        f"upload id, got {got!r}"
    )
    held = wisdom.get_content(knowledgeBaseId=home, contentId=content_id)["content"]
    assert held["revisionId"] == start["revisionId"], "the refused update still moved the revision"
    kept = _bytes_at(ctx, held["url"])
    assert kept == _ORIGINAL, f"after the refused update the content served {kept[:80]!r}"

    wisdom.update_content(
        knowledgeBaseId=home, contentId=content_id, revisionId=start["revisionId"],
        uploadId=_stage(ctx, wisdom, home, _LOCAL),
    )
    applied = _ready(wisdom, home, content_id, start["revisionId"])
    now = _bytes_at(ctx, applied["url"])
    assert now == _LOCAL, f"the own-knowledge-base update served {now[:80]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
