"""update-content-upload-switches-content-type-to-html."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-upload-switches-content-type-to-html"
GROUP = "content"
SERVICES = ["wisdom"]

_PLAIN = b"Store hours: nine to five on weekdays.\n"
_HTML = b"<html><body><h1>Store hours</h1><p>Nine to six, Monday to Saturday.</p></body></html>"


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


def _staged(ctx, wisdom, kb_id: str, media_type: str, body: bytes) -> str:
    """PUT ``body`` to a fresh presigned upload slot of ``media_type``; returns the uploadId."""
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType=media_type)
    resp = requests.put(
        ctx.endpoint_url(slot["url"]),
        data=body,
        headers=dict(slot.get("headersToInclude", {})),
        verify=ctx.http_verify,
        timeout=30,
    )
    assert resp.status_code == 200, f"{media_type} PUT answered {resp.status_code}"
    return slot["uploadId"]


def _ready(wisdom, kb_id: str, content_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            return content
        assert content["status"].endswith("_IN_PROGRESS"), f"content reached {content['status']!r}"
        assert time.monotonic() < deadline, f"content still {content['status']!r} at the deadline"
        time.sleep(2)


def _fetch(ctx, content: dict) -> bytes:
    resp = requests.get(ctx.endpoint_url(content["url"]), verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"content URL answered {resp.status_code}"
    return resp.content


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An UpdateContent naming a text/html upload turns text/plain content into text/html: the
    content type follows the new upload and its URL serves the HTML bytes.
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

    name = ctx.unique_name("sim2real-hours-")
    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=name,
        uploadId=_staged(ctx, wisdom, kb_id, "text/plain", _PLAIN),
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _gone(
            lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )
    first = _ready(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))
    assert first["contentType"] == "text/plain", f"created as {first['contentType']!r}"
    assert _fetch(ctx, first) == _PLAIN, "the created content does not serve its plain upload"

    wisdom.update_content(
        knowledgeBaseId=kb_id,
        contentId=content_id,
        uploadId=_staged(ctx, wisdom, kb_id, "text/html", _HTML),
    )
    second = _ready(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))
    assert second["contentType"] == "text/html", f"after the html upload: {second['contentType']!r}"
    assert second["name"] == name, f"the update renamed the content to {second['name']!r}"
    assert second["revisionId"] != first["revisionId"], "the new upload kept the old revision"
    served = _fetch(ctx, second)
    assert served == _HTML, f"the content serves {served[:120]!r} instead of the html upload"

    summary = wisdom.get_content_summary(knowledgeBaseId=kb_id, contentId=content_id)
    assert summary["contentSummary"]["contentType"] == "text/html", (
        f"the summary still reports {summary['contentSummary']['contentType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
