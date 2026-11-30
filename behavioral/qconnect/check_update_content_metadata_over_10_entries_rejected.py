"""update-content-metadata-over-10-entries-rejected."""

from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-metadata-over-10-entries-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted instead of refused: {answer!r}")


def _wait_status(read, wanted: str, budget_s: float) -> dict:
    """Poll ``read()`` until its ``status`` is ``wanted``; raise on a failed status or timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] == wanted:
            return item
        if item["status"].endswith("FAILED"):
            raise AssertionError(f"status went to {item['status']!r} instead of {wanted!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"status still {item['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _upload(ctx, upload: dict, body: bytes) -> None:
    url, extra = ctx.endpoint_route(upload["url"])
    request = urllib.request.Request(
        url=url, data=body, method="PUT", headers={**upload["headersToInclude"], **extra}
    )
    with urllib.request.urlopen(request, timeout=30) as reply:
        assert 200 <= reply.status < 300, f"upload PUT answered {reply.status}, expected 2xx"


@tags("dp:endpoint", "axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Content metadata holding 10 entries is accepted on update, 11 entries are refused as invalid
    input, and the refused update leaves the stored metadata as the accepted one set it.
    """
    qc = ctx.client("qconnect")

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-qc-metakb-"),
        knowledgeBaseType="CUSTOM",
        description="sim2real content metadata bound",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _wait_status(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"], "ACTIVE", 120
    )

    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    _upload(ctx, upload, b"Orders ship within two business days.")
    content_id = qc.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-behav-qc-meta-"),
        metadata={"team": "fulfilment"},
        uploadId=upload["uploadId"],
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )
    _wait_status(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"], "ACTIVE", 120
    )

    # Single-letter keys keep the order the refusal echoes the map in the order they were added.
    ten = {key: f"v-{key}" for key in "abcdefghij"}
    qc.update_content(knowledgeBaseId=kb_id, contentId=content_id, metadata=ten)
    accepted = qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
    assert accepted["metadata"] == ten, (
        f"after a 10-entry metadata update the stored metadata is {accepted['metadata']!r}"
    )

    eleven = {**ten, "k": "v-k"}
    rendered = ", ".join(f"{key}={value}" for key, value in eleven.items())
    code, message = _refusal(
        lambda: qc.update_content(knowledgeBaseId=kb_id, contentId=content_id, metadata=eleven)
    )
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{{{rendered}}}' at 'metadata' failed to satisfy "
        "constraint: Member must have length less than or equal to 10",
    ), (
        f"an 11-entry metadata map answered {(code, message)!r}"
    )

    after = qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
    assert after["metadata"] == ten, (
        f"the refused update changed the stored metadata to {after['metadata']!r}"
    )
    assert after["revisionId"] == accepted["revisionId"], (
        "the refused update advanced the content revision "
        f"({accepted['revisionId']!r} -> {after['revisionId']!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
