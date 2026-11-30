"""update-content-metadata-eleven-entries-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-metadata-eleven-entries-rejected"
GROUP = "content"
SERVICES = ["wisdom"]

_LIMIT = 10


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


def _settled(wisdom, kb_id: str, content_id: str, budget_s: float) -> dict:
    """The content once it is ACTIVE again; any FAILED status ends the wait."""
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
    """UpdateContent stores metadata of exactly ten entries but refuses eleven with
    ValidationException, leaving the stored ten entries and the revision as they were.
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
        data=b"Warranty claims need the serial number printed under the battery.\n",
        headers=dict(slot.get("headersToInclude", {})),
        verify=ctx.http_verify,
        timeout=30,
    )
    assert put.status_code == 200, f"upload PUT answered {put.status_code}: {put.text[:300]!r}"
    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-article-"),
        uploadId=slot["uploadId"],
        tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(
        _gone(
            lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )
    _settled(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))

    at_limit = {f"attr{i:02d}": f"value-{i}" for i in range(_LIMIT)}
    wisdom.update_content(knowledgeBaseId=kb_id, contentId=content_id, metadata=at_limit)
    stored = _settled(wisdom, kb_id, content_id, _budget_s(ctx, 120.0))
    assert stored["metadata"] == at_limit, f"ten entries were stored as {stored['metadata']!r}"

    over = {**at_limit, f"attr{_LIMIT:02d}": "one-too-many"}
    code, message = _refusal(
        lambda: wisdom.update_content(knowledgeBaseId=kb_id, contentId=content_id, metadata=over)
    )
    # The echoed map's entry order is not documented, so the entries are compared as a set and
    # the order alone is taken from the answer.
    _, _, rest = message.partition("{")
    rendered, _, _ = rest.partition("}")
    entries = rendered.split(", ")
    want = {f"{k}={v}" for k, v in over.items()}
    assert len(entries) == len(want) and set(entries) == want, (
        f"the refusal echoed metadata entries {entries!r}, expected {sorted(want)!r}"
    )
    echoed = ", ".join(entries)
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{{{echoed}}}' at 'metadata' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"eleven metadata entries gave {(code, message)!r}"

    after = _settled(wisdom, kb_id, content_id, _budget_s(ctx, 60.0))
    assert after["metadata"] == at_limit, f"a refused update left metadata {after['metadata']!r}"
    assert after["revisionId"] == stored["revisionId"], "a refused update moved the revision"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
