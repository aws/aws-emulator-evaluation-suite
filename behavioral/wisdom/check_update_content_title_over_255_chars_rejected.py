"""update-content-title-over-255-chars-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-title-over-255-chars-rejected"
GROUP = "content"
SERVICES = ["wisdom"]

_MAX_TITLE = 255


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {got!r}")


def _gone(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _budget_s(ctx, cap: float) -> float:
    """``cap`` seconds, shortened so the wait ends before the runner's own deadline."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


def _when_active(wisdom, kb_id: str, content_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            return content
        assert content["status"].endswith("_IN_PROGRESS"), f"content reached {content['status']!r}"
        assert time.monotonic() < deadline, f"content still {content['status']!r} at the deadline"
        time.sleep(2)


@tags("dp:endpoint", "plane:data", "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateContent accepts a 255-character title and refuses a 256-character one with
    ValidationException, keeping the stored title and revision unchanged.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-kb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _gone(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )

    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    put = requests.put(
        ctx.endpoint_url(slot["url"]),
        data=b"Replacement filters ship within two business days of the order.\n",
        headers=dict(slot.get("headersToInclude", {})),
        verify=ctx.http_verify,
        timeout=30,
    )
    assert put.status_code == 200, f"upload PUT answered {put.status_code}: {put.text[:300]!r}"
    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-article-"),
        uploadId=slot["uploadId"],
        title="Filter shipping times",
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _gone(
            lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )
    _when_active(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))

    longest = ("Filter shipping " * 20)[:_MAX_TITLE]
    wisdom.update_content(knowledgeBaseId=kb_id, contentId=content_id, title=longest)
    stored = _when_active(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))
    assert stored["title"] == longest, f"a {_MAX_TITLE}-char title was stored as {stored['title']!r}"

    too_long = longest + "X"
    got = _refusal(
        lambda: wisdom.update_content(knowledgeBaseId=kb_id, contentId=content_id, title=too_long)
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'title' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_TITLE}",
    ), f"a {_MAX_TITLE + 1}-char title gave {got!r}"

    after = _when_active(wisdom, kb_id, content_id, _budget_s(ctx, 60.0))
    assert after["title"] == longest, f"a refused update left the title {after['title']!r}"
    assert after["revisionId"] == stored["revisionId"], "a refused update moved the revision"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
