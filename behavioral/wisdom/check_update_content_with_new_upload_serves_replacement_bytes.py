"""update-content-with-new-upload-serves-replacement-bytes."""
from __future__ import annotations

import re
import time
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-with-new-upload-serves-replacement-bytes"
GROUP = "data-plane"
SERVICES = ["wisdom"]

# knowledgeBaseId and contentId follow the model's Uuid pattern.
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _uuid(value, what: str) -> str:
    """Return ``value`` once it matches the Uuid pattern; a mismatch names its type and length."""
    assert isinstance(value, str) and _UUID.match(value), (
        f"{what} does not match the Uuid pattern: {type(value).__name__} of "
        f"{len(value) if isinstance(value, str) else 0} chars"
    )
    return value


def _sized(value, what: str, longest: int) -> str:
    """Return ``value`` once it is a string of 1 to ``longest`` chars, its length in the model."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} is a {type(value).__name__} outside 1 to {longest} chars"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure except the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put_asset(ctx, wisdom, kb_id: str, content_type: str, body: bytes) -> str:
    """Stage ``body`` at a fresh presigned upload target and return its upload id."""
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType=content_type)
    url, routing = ctx.endpoint_route(slot["url"])
    request = urllib.request.Request(
        url, data=body, method="PUT", headers={**slot["headersToInclude"], **routing}
    )
    with urllib.request.urlopen(request, timeout=30) as answer:
        assert answer.status == 200, f"staging PUT answered {answer.status!r}, expected 200"
    return _sized(slot["uploadId"], "uploadId", 1200)


def _fetch(ctx, url: str) -> bytes:
    target, routing = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(target, headers=routing), timeout=30) as r:
        return r.read()


def _settled(wisdom, kb_id: str, content_id: str, accept, budget_s: float = 120.0) -> dict:
    """Re-read the content until ``accept`` holds for it; raise naming the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if accept(content):
            return content
        if time.monotonic() > deadline:
            raise AssertionError(
                f"content never settled in {budget_s}s: status={content.get('status')!r} "
                f"contentType={content.get('contentType')!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateContent with a new upload replaces what the content's download URL serves and its type,
    under a new revision, while the content keeps its id and name.
    """
    wisdom = ctx.client("wisdom")
    kb_id = _uuid(wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"], "knowledgeBaseId")
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                  "ResourceNotFoundException")
    )

    first = f"first revision {uuid.uuid4().hex}".encode()
    second = f"<html><body><p>second revision {uuid.uuid4().hex}</p></body></html>".encode()

    name = ctx.unique_name("sim2real-behav-doc-")
    created = wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=name,
        uploadId=_put_asset(ctx, wisdom, kb_id, "text/plain", first),
        tags={"sim2real": CHECK},
    )["content"]
    content_id = _uuid(created["contentId"], "contentId")
    _sized(created["revisionId"], "revisionId", 4096)
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
                  "ResourceNotFoundException")
    )

    original = _settled(wisdom, kb_id, content_id, lambda c: c["status"] == "ACTIVE")
    assert original["contentType"] == "text/plain", (
        f"content type after create was {original['contentType']!r}, expected 'text/plain'"
    )
    served = _fetch(ctx, original["url"])
    assert served == first, f"download before the update served {served!r}, expected {first!r}"

    replacement = _put_asset(ctx, wisdom, kb_id, "text/html", second)
    updated = wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, uploadId=replacement
    )["content"]
    _sized(updated["revisionId"], "revisionId", 4096)
    assert updated["revisionId"] != original["revisionId"], (
        "UpdateContent with a new upload kept the earlier revisionId"
    )

    current = _settled(
        wisdom, kb_id, content_id,
        lambda c: c["status"] == "ACTIVE" and c["revisionId"] == updated["revisionId"],
    )
    assert current["contentType"] == "text/html", (
        f"content type after the update was {current['contentType']!r}, expected 'text/html'"
    )
    assert (current["contentId"], current["name"]) == (content_id, name), (
        f"the update changed identity: name {current['name']!r}, expected {name!r}"
    )
    served = _fetch(ctx, current["url"])
    assert served == second, f"download after the update served {served!r}, expected {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
