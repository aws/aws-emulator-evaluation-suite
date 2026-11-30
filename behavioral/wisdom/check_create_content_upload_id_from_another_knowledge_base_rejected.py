"""create-content-upload-id-from-another-knowledge-base-rejected."""
from __future__ import annotations

import re
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-content-upload-id-from-another-knowledge-base-rejected"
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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _knowledge_base(ctx, wisdom) -> str:
    kb_id = _uuid(wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"], "knowledgeBaseId")
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                  "ResourceNotFoundException")
    )
    return kb_id


def _names_in(wisdom, kb_id: str) -> set:
    names = set()
    for page in wisdom.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        names.update(c["name"] for c in page["contentSummaries"])
    return names


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An uploadId minted for one knowledge base cannot become content of another one, and nothing
    is created there; the same uploadId then becomes content in the knowledge base it was minted for.
    """
    wisdom = ctx.client("wisdom")
    owner = _knowledge_base(ctx, wisdom)
    other = _knowledge_base(ctx, wisdom)

    assert owner != other, "two CreateKnowledgeBase calls returned the same knowledgeBaseId"

    slot = wisdom.start_content_upload(knowledgeBaseId=owner, contentType="text/plain")
    upload_id = _sized(slot["uploadId"], "uploadId", 1200)
    target, routing = ctx.endpoint_route(slot["url"])
    request = urllib.request.Request(
        target, data=b"staged for one knowledge base", method="PUT",
        headers={**slot["headersToInclude"], **routing},
    )
    with urllib.request.urlopen(request, timeout=30) as put:
        assert put.status == 200, f"staging PUT answered {put.status!r}, expected 200"

    name = ctx.unique_name("sim2real-behav-doc-")
    got = _refusal(
        lambda: wisdom.create_content(
            knowledgeBaseId=other, name=name, uploadId=upload_id, tags={"sim2real": CHECK}
        )
    )
    assert got == ("ValidationException", "Invalid Upload Id"), (
        f"CreateContent in another knowledge base was refused with {got!r}"
    )
    assert name not in _names_in(wisdom, other), "the refused CreateContent left content behind"

    content_id = _uuid(wisdom.create_content(
        knowledgeBaseId=owner, name=name, uploadId=upload_id, tags={"sim2real": CHECK}
    )["content"]["contentId"], "contentId")
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_content(knowledgeBaseId=owner, contentId=content_id),
                  "ResourceNotFoundException")
    )
    deadline = time.monotonic() + 120
    while True:
        status = wisdom.get_content(knowledgeBaseId=owner, contentId=content_id)["content"]["status"]
        if status == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"content stayed {status!r} for 120s, expected ACTIVE")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
