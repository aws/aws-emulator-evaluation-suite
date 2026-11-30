"""one-upload-backs-independent-contents."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-upload-backs-independent-contents"
GROUP = "content"
SERVICES = ["wisdom"]

_ARTICLE = b"Orders ship within two business days; tracking arrives by email.\n"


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


def _until_refused(fn, budget_s: float = 60.0) -> tuple[str, str]:
    """Re-read until ``fn`` raises, then return its (code, message); a read that never fails raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            last = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted content was still readable after {budget_s}s: {last!r}")
        time.sleep(2)


def _until_active(wisdom, kb_id: str, content_id: str, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            return content
        if time.monotonic() > deadline:
            raise AssertionError(f"content stayed {content['status']!r} for {budget_s}s")
        time.sleep(2)


def _download(ctx, url: str) -> bytes:
    target, extra = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(target, headers=extra), timeout=30) as resp:
        return resp.read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """One upload id can back several contents: each becomes ACTIVE with its own id and serves
    the uploaded bytes; a deleted one is not found to a read or a second delete, and the other
    stays readable and serving them.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-share-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))

    up = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    target, extra = ctx.endpoint_route(up["url"])
    put = urllib.request.Request(target, data=_ARTICLE, method="PUT",
                                 headers={**up["headersToInclude"], **extra})
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert resp.status == 200, f"upload PUT answered {resp.status}, expected 200"

    ids = []
    for label in ("first", "second"):
        cid = wisdom.create_content(
            knowledgeBaseId=kb_id, name=ctx.unique_name(f"sim2real-behav-{label}-"),
            uploadId=up["uploadId"],
        )["content"]["contentId"]
        ctx.on_cleanup(_teardown(
            lambda c=cid: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=c),
            "ResourceNotFoundException"))
        ids.append(cid)
    first, second = ids
    assert first != second, "two CreateContent calls returned the same content id"

    for cid in ids:
        served = _download(ctx, _until_active(wisdom, kb_id, cid)["url"])
        assert served == _ARTICLE, f"content served {served[:80]!r}, not the shared upload"

    wisdom.delete_content(knowledgeBaseId=kb_id, contentId=first)
    got = _until_refused(lambda: wisdom.get_content(knowledgeBaseId=kb_id, contentId=first))
    assert got == ("ResourceNotFoundException", "Content does not exist."), (
        f"reading the deleted content gave {got!r}"
    )
    try:
        wisdom.delete_content(knowledgeBaseId=kb_id, contentId=first)
    except ClientError as exc:
        again = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError("a second DeleteContent on the deleted content was accepted")
    assert again == ("ResourceNotFoundException", "Content does not exist."), (
        f"deleting the already-deleted content gave {again!r}"
    )
    survivor = wisdom.get_content(knowledgeBaseId=kb_id, contentId=second)["content"]
    assert survivor["status"] == "ACTIVE", f"the other content became {survivor['status']!r}"
    served = _download(ctx, survivor["url"])
    assert served == _ARTICLE, f"after the delete the other content served {served[:80]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
