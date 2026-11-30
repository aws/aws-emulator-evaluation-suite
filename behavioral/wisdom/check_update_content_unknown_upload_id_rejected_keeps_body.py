"""update-content-unknown-upload-id-rejected-keeps-body."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-unknown-upload-id-rejected-keeps-body"
GROUP = "content"
SERVICES = ["wisdom"]

_FIRST_BODY = b"Reset a router by holding the rear button for ten seconds.\n"
_SECOND_BODY = b"Reset a router from the admin page under Maintenance, then Restart.\n"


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


def _put_asset(ctx, wisdom, kb_id: str, body: bytes) -> str:
    """Upload ``body`` as text/plain through a presigned URL; returns its uploadId."""
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    resp = requests.put(
        ctx.endpoint_url(slot["url"]),
        data=body,
        headers=dict(slot.get("headersToInclude", {})),
        verify=ctx.http_verify,
        timeout=30,
    )
    assert resp.status_code == 200, f"upload PUT answered {resp.status_code}: {resp.text[:300]!r}"
    return slot["uploadId"]


def _active(wisdom, kb_id: str, content_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            return content
        assert content["status"].endswith("_IN_PROGRESS"), f"content reached {content['status']!r}"
        assert time.monotonic() < deadline, f"content still {content['status']!r} at the deadline"
        time.sleep(2)


def _budget_s(ctx, cap: float) -> float:
    """``cap`` seconds, shortened so the wait ends before the runner's own deadline."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


def _served(ctx, content: dict) -> bytes:
    resp = requests.get(ctx.endpoint_url(content["url"]), verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"content URL answered {resp.status_code}"
    return resp.content


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """UpdateContent with an uploadId no upload minted is refused with ValidationException, and the
    content keeps its revision and served bytes; a real upload then replaces the bytes.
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

    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-article-"),
        uploadId=_put_asset(ctx, wisdom, kb_id, _FIRST_BODY),
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _gone(
            lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )
    before = _active(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))
    assert _served(ctx, before) == _FIRST_BODY, "the created content does not serve its upload"

    bogus = ctx.unique_name("sim2real-no-such-upload-")
    got = _refusal(
        lambda: wisdom.update_content(knowledgeBaseId=kb_id, contentId=content_id, uploadId=bogus)
    )
    assert got == ("ValidationException", "Invalid uploadId"), f"unknown uploadId gave {got!r}"

    after_refusal = _active(wisdom, kb_id, content_id, _budget_s(ctx, 60.0))
    assert after_refusal["revisionId"] == before["revisionId"], "a refused update moved the revision"
    assert _served(ctx, after_refusal) == _FIRST_BODY, "a refused update changed the served bytes"

    updated = wisdom.update_content(
        knowledgeBaseId=kb_id,
        contentId=content_id,
        uploadId=_put_asset(ctx, wisdom, kb_id, _SECOND_BODY),
    )["content"]
    assert updated["contentId"] == content_id, "the update answered for another content id"
    final = _active(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))
    assert final["revisionId"] != before["revisionId"], "a stored upload kept the old revision"
    served = _served(ctx, final)
    assert served == _SECOND_BODY, f"after a real upload the content serves {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
