"""update-content-title-over-255-chars-rejected."""

from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-title-over-255-chars-rejected"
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
    """A content title of 255 characters is accepted, one of 256 is refused as invalid input,
    and the refused update leaves the stored title and revision as the accepted one set them.
    """
    qc = ctx.client("qconnect")

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-qc-titlekb-"),
        knowledgeBaseType="CUSTOM",
        description="sim2real content title bound",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    _wait_status(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"], "ACTIVE", 120
    )

    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    _upload(ctx, upload, b"Refunds are accepted within thirty days of delivery.")
    content_id = qc.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-behav-qc-title-"),
        title="Refund policy",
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

    at_limit = "R" * 255
    qc.update_content(knowledgeBaseId=kb_id, contentId=content_id, title=at_limit)
    accepted = qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
    assert accepted["title"] == at_limit, (
        f"after a 255-character title update the stored title has {len(accepted['title'])} chars"
    )

    over_limit = "R" * 256
    got = _refusal(
        lambda: qc.update_content(knowledgeBaseId=kb_id, contentId=content_id, title=over_limit)
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'title' failed to satisfy "
        "constraint: Member must have length less than or equal to 255",
    ), f"a 256-character title answered {got!r}"

    after = qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
    assert after["title"] == at_limit, (
        f"the refused update changed the stored title to one of {len(after['title'])} chars"
    )
    assert after["revisionId"] == accepted["revisionId"], (
        "the refused update advanced the content revision "
        f"({accepted['revisionId']!r} -> {after['revisionId']!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
