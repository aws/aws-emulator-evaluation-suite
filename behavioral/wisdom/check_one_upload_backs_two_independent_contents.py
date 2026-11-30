"""one-upload-backs-two-independent-contents."""
from __future__ import annotations

import re
import time
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-upload-backs-two-independent-contents"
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


def _active(wisdom, kb_id: str, content_id: str) -> dict:
    """Re-read the content until it is ACTIVE, raising after a bounded wait."""
    deadline = time.monotonic() + 120
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            return content
        if time.monotonic() > deadline:
            raise AssertionError(f"content stayed {content['status']!r} for 120s, expected ACTIVE")
        time.sleep(2)


def _download(ctx, url: str) -> bytes:
    target, routing = ctx.endpoint_route(url)
    with urllib.request.urlopen(urllib.request.Request(target, headers=routing), timeout=30) as r:
        return r.read()


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """One staged upload can back two pieces of content with distinct ids that both serve its bytes,
    and deleting one leaves the other readable and serving them.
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

    body = f"shared asset {uuid.uuid4().hex}".encode()
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    target, routing = ctx.endpoint_route(slot["url"])
    request = urllib.request.Request(
        target, data=body, method="PUT", headers={**slot["headersToInclude"], **routing}
    )
    with urllib.request.urlopen(request, timeout=30) as put:
        assert put.status == 200, f"staging PUT answered {put.status!r}, expected 200"
    upload_id = _sized(slot["uploadId"], "uploadId", 1200)

    ids = []
    for _ in range(2):
        content_id = _uuid(wisdom.create_content(
            knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-behav-doc-"),
            uploadId=upload_id, tags={"sim2real": CHECK},
        )["content"]["contentId"], "contentId")
        ctx.on_cleanup(
            _teardown(lambda cid=content_id: wisdom.delete_content(knowledgeBaseId=kb_id,
                                                                    contentId=cid),
                      "ResourceNotFoundException")
        )
        ids.append(content_id)
    assert ids[0] != ids[1], "two CreateContent calls from one upload returned the same contentId"

    for content_id in ids:
        served = _download(ctx, _active(wisdom, kb_id, content_id)["url"])
        assert served == body, f"a content backed by the shared upload served {served!r}"

    wisdom.delete_content(knowledgeBaseId=kb_id, contentId=ids[0])
    try:
        wisdom.get_content(knowledgeBaseId=kb_id, contentId=ids[0])
    except ClientError as exc:
        code = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError("GetContent still answered for the deleted content")
    assert code == ("ResourceNotFoundException", "Content does not exist."), (
        f"GetContent of the deleted content answered {code!r}"
    )
    try:
        wisdom.delete_content(knowledgeBaseId=kb_id, contentId=ids[0])
    except ClientError as exc:
        code = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError("a second DeleteContent of the deleted content succeeded")
    assert code == ("ResourceNotFoundException", "Content does not exist."), (
        f"a second DeleteContent of the deleted content answered {code!r}"
    )

    served = _download(ctx, _active(wisdom, kb_id, ids[1])["url"])
    assert served == body, f"the surviving content served {served!r} after its sibling was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
