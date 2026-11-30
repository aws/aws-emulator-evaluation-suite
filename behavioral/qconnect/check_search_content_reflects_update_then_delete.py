"""search-content-reflects-update-then-delete."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-reflects-update-then-delete"
GROUP = "read-after-write"
SERVICES = ["qconnect"]


def _drop(undo):
    """A cleanup that treats only ResourceNotFoundException as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _wait_for(read, done, what: str, *, budget_s: float = 120.0, pause_s: float = 2.0):
    """Re-read until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """SearchContent reflects a title and metadata update written just before, at the revision
    GetContent reports, and stops finding the content once it is deleted.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-raw-kb-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_drop(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id)))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )

    name = ctx.unique_name("sim2real-qc-raw-doc-")
    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, route = ctx.endpoint_route(upload["url"])
    put = urllib.request.Request(
        url=url, data=b"warranty terms: one year parts and labour", method="PUT",
        headers={**upload["headersToInclude"], **route},
    )
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert resp.status in (200, 204), f"document upload answered HTTP {resp.status}"
    created = qc.create_content(
        knowledgeBaseId=kb_id, name=name, title="Warranty draft", metadata={"stage": "draft"},
        uploadId=upload["uploadId"], tags={"sim2real": CHECK},
    )["content"]
    content_id = created["contentId"]
    ctx.on_cleanup(
        _drop(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id))
    )
    original = _wait_for(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"],
        lambda c: c["status"] == "ACTIVE",
        "content ACTIVE",
    )

    by_name = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": name}]}

    def _summaries():
        return qc.search_content(knowledgeBaseId=kb_id, searchExpression=by_name)["contentSummaries"]

    before = _wait_for(
        _summaries, lambda s: len(s) == 1 and s[0]["revisionId"] == original["revisionId"],
        "the search showing the created revision",
    )[0]
    assert (before["title"], before["metadata"]) == ("Warranty draft", {"stage": "draft"}), (
        f"before the update the search showed {before['title']!r} / {before['metadata']!r}"
    )

    updated = qc.update_content(
        knowledgeBaseId=kb_id, contentId=content_id, revisionId=original["revisionId"],
        title="Warranty final", metadata={"stage": "final", "owner": "support"},
    )["content"]
    assert updated["revisionId"] != original["revisionId"], (
        "UpdateContent returned the revision it was given instead of a new one"
    )
    current = _wait_for(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"],
        lambda c: c["status"] == "ACTIVE" and c["title"] == "Warranty final",
        "the updated content ACTIVE",
    )
    assert current["revisionId"] == updated["revisionId"], (
        "GetContent reports a different revision from the one UpdateContent returned"
    )

    after = _wait_for(
        _summaries, lambda s: len(s) == 1 and s[0]["revisionId"] == current["revisionId"],
        "the search showing the updated revision",
    )[0]
    assert after["contentId"] == content_id, "the search now names a different content id"
    assert after["name"] == name, f"the summary name became {after['name']!r}, expected {name!r}"
    assert after["title"] == "Warranty final", f"the summary title is {after['title']!r}"
    assert after["metadata"] == {"stage": "final", "owner": "support"}, (
        f"the summary metadata is {after['metadata']!r}, expected the replaced map"
    )
    assert after["status"] == "ACTIVE", f"the summary status is {after['status']!r}"

    qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id)
    gone = _wait_for(_summaries, lambda s: s == [], "the search no longer finding the content")
    assert gone == [], f"the deleted content is still found: {len(gone)} summary(ies)"
    got = _refusal(lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id))
    assert got == ("ResourceNotFoundException", "Content does not exist."), (
        f"GetContent of the deleted content answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
