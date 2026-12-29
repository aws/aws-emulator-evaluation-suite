"""update-content-revision-id-over-4096-rejected."""
from __future__ import annotations

import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-content-revision-id-over-4096-rejected"
GROUP = "validation"
SERVICES = ["wisdom"]

_REVISION_MAX = 4096
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _settled(ctx, wisdom, kb_id: str, content_id: str, title: str | None = None) -> dict:
    """GetContent once the content has left its in-progress states and, if given, shows ``title``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60.0)))
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        settled = content["status"] not in ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS")
        if settled and (title is None or content["title"] == title):
            return content
        if time.monotonic() >= deadline:
            return content
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateContent refuses a revisionId of 4097 characters with ValidationException; one of 4096
    passes validation and fails the revision lock, and the stored revision then applies the update.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-rev-kb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda k=kb_id: wisdom.delete_knowledge_base(knowledgeBaseId=k),
                             "ResourceNotFoundException"))
    assert _UUID.match(kb_id), "CreateKnowledgeBase returned a knowledgeBaseId that is not a UUID"

    started = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    put = urllib.request.Request(
        ctx.endpoint_url(started["url"]),
        data=b"Store hours are nine to five on weekdays.",
        method="PUT",
        headers=dict(started.get("headersToInclude") or {}),
    )
    with urllib.request.urlopen(put, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status in (200, 204), f"the upload PUT answered status {resp.status!r}"

    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-behav-rev-"),
        uploadId=started["uploadId"],
        title="Opening hours",
    )["content"]["contentId"]
    ctx.on_cleanup(_teardown(
        lambda c=content_id: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=c),
        "ResourceNotFoundException",
    ))
    assert _UUID.match(content_id), "CreateContent returned a contentId that is not a UUID"
    before = _settled(ctx, wisdom, kb_id, content_id)
    assert before["status"] == "ACTIVE", f"new content settled as {before['status']!r}"
    revision = before["revisionId"]
    assert isinstance(revision, str) and 1 <= len(revision) <= _REVISION_MAX, (
        f"GetContent returned a revisionId of length {len(revision or '')}, not 1..{_REVISION_MAX}"
    )
    assert revision != "r" * len(revision), "the stored revisionId collides with the probe values"

    over = "r" * (_REVISION_MAX + 1)
    got = _refusal(lambda: wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=over, title="Hours over",
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'revisionId' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_REVISION_MAX}",
    ), f"a {_REVISION_MAX + 1}-character revisionId was refused as {got[0]!r}: {got[1][-160:]!r}"

    at_limit = "r" * _REVISION_MAX
    got = _refusal(lambda: wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=at_limit, title="Hours at limit",
    ))
    # a revisionId within the length bound reaches the lock, which AWS answers with no message
    assert got == ("PreconditionFailedException", ""), (
        f"a {_REVISION_MAX}-character revisionId that is not the stored one gave {got!r}"
    )

    untouched = _settled(ctx, wisdom, kb_id, content_id)
    assert (untouched["title"], untouched["revisionId"]) == ("Opening hours", revision), (
        f"a refused update changed the content: title {untouched['title']!r}, "
        f"revision changed: {untouched['revisionId'] != revision}"
    )

    # the lock accepts the revision read before the refusals only if neither refusal advanced it
    applied = wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=revision, title="Weekday hours",
    )["content"]
    assert applied["title"] == "Weekday hours", f"UpdateContent echoed title {applied['title']!r}"
    after = _settled(ctx, wisdom, kb_id, content_id, title="Weekday hours")
    assert after["title"] == "Weekday hours", f"the update on the stored revision left {after['title']!r}"
    assert after["revisionId"] != revision, "the applied update kept the earlier revisionId"
    got = _refusal(lambda: wisdom.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=revision, title="Hours stale",
    ))
    assert got == ("PreconditionFailedException", ""), (
        f"the revisionId replaced by the applied update was answered {got!r}"
    )
    final = _settled(ctx, wisdom, kb_id, content_id)
    assert (final["title"], final["revisionId"]) == ("Weekday hours", after["revisionId"]), (
        f"a refused update changed the content: title {final['title']!r}, "
        f"revision changed: {final['revisionId'] != after['revisionId']}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
