"""update-content-new-upload-replaces-served-bytes."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-new-upload-replaces-served-bytes"
GROUP = "content"
SERVICES = ["wisdom"]

_DRAFT = b"Returns are accepted for 14 days after delivery.\n"
_REVISED = b"Returns are accepted for 30 days after delivery, with a prepaid label.\n"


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


def _send(ctx, wisdom, kb_id: str, data: bytes) -> str:
    """PUT ``data`` to a fresh presigned upload URL and return the upload id."""
    up = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    target, extra = ctx.endpoint_route(up["url"])
    req = urllib.request.Request(target, data=data, method="PUT",
                                 headers={**up["headersToInclude"], **extra})
    with urllib.request.urlopen(req, timeout=30) as resp:
        assert resp.status == 200, f"upload PUT answered {resp.status}, expected 200"
    return up["uploadId"]


def _settled(wisdom, kb_id: str, content_id: str, revision: str | None,
             budget_s: float = 90.0) -> dict:
    """GetContent until ACTIVE and, when ``revision`` is given, on a revision other than it."""
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE" and content["revisionId"] != revision:
            return content
        if time.monotonic() > deadline:
            raise AssertionError(
                f"content not ACTIVE on a new revision after {budget_s}s: {content['status']!r}"
            )
        time.sleep(2)


def _served(ctx, url: str) -> bytes:
    target, extra = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(target, headers=extra), timeout=30) as resp:
        return resp.read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """UpdateContent with a new upload id replaces the bytes the content serves under the same
    content id and name, on a new revision, keeping the title it was given.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-revise-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-behav-policy-")
    title = "Return policy"
    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id, name=name, title=title, uploadId=_send(ctx, wisdom, kb_id, _DRAFT),
    )["content"]["contentId"]
    ctx.on_cleanup(_teardown(
        lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
        "ResourceNotFoundException"))
    before = _settled(wisdom, kb_id, content_id, None)
    assert _served(ctx, before["url"]) == _DRAFT, "the created content did not serve its upload"

    wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=before["revisionId"],
        uploadId=_send(ctx, wisdom, kb_id, _REVISED),
    )
    after = _settled(wisdom, kb_id, content_id, before["revisionId"])
    served = _served(ctx, after["url"])
    assert served == _REVISED, f"after the update the content served {served[:80]!r}"
    assert (after["name"], after["title"]) == (name, title), (
        f"the update changed name/title to {(after['name'], after['title'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
