"""deleted-content-get-and-update-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-content-get-and-update-rejected"
GROUP = "content"
SERVICES = ["qconnect"]


def _gone_ok(undo, *codes: str):
    """Cleanup wrapper: only the resource's own not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _wait_for(read, done, what: str, *, budget_s: float = 120.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _named(qc, kb_id: str, name: str) -> set:
    """Content ids SearchContent returns for an exact name match."""
    expr = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": name}]}
    return {
        c["contentId"]
        for page in qc.get_paginator("search_content").paginate(knowledgeBaseId=kb_id, searchExpression=expr)
        for c in page["contentSummaries"]
    }


def _get_status(qc, kb_id: str, content_id: str) -> str:
    """The content's status, or the not-found code once it is gone."""
    try:
        return qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ResourceNotFoundException"
        raise


@tags("dp:endpoint", "axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleted content is refused by GetContent, GetContentSummary and UpdateContent with
    not-found, and drops out of a name search, while a live sibling stays readable and searchable.
    """
    qc = ctx.client("qconnect")
    kb_name = ctx.unique_name("sim2real-behav-qc-del-kb-")
    doomed = ctx.unique_name("sim2real-behav-qc-del-x-")
    kept = ctx.unique_name("sim2real-behav-qc-del-k-")

    kb_id = qc.create_knowledge_base(
        name=kb_name, knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )

    ids = {}
    for name in (doomed, kept):
        slot = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
        put = requests.put(
            ctx.endpoint_url(slot["url"]), data=f"Article {name}.\n".encode(),
            headers=dict(slot.get("headersToInclude") or {}), timeout=30, verify=ctx.http_verify,
        )
        assert 200 <= put.status_code < 300, f"presigned upload answered {put.status_code}"
        cid = qc.create_content(
            knowledgeBaseId=kb_id, name=name, uploadId=slot["uploadId"], tags={"sim2real": CHECK}
        )["content"]["contentId"]
        ctx.on_cleanup(
            _gone_ok(lambda c=cid: qc.delete_content(knowledgeBaseId=kb_id, contentId=c), "ResourceNotFoundException")
        )
        ids[name] = cid
    for name, cid in ids.items():
        _wait_for(lambda c=cid: _get_status(qc, kb_id, c), lambda s: s == "ACTIVE", f"{name} ACTIVE")
        _wait_for(lambda n=name: _named(qc, kb_id, n), lambda hits, c=cid: hits == {c}, f"search hit for {name}")

    dead = ids[doomed]
    revision = qc.get_content(knowledgeBaseId=kb_id, contentId=dead)["content"]["revisionId"]
    qc.delete_content(knowledgeBaseId=kb_id, contentId=dead)
    _wait_for(lambda: _get_status(qc, kb_id, dead), lambda s: s == "ResourceNotFoundException", "deleted content gone")

    got = _refusal(lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=dead))
    assert got == ("ResourceNotFoundException", "Content does not exist."), f"GetContent on deleted content: {got!r}"
    got = _refusal(lambda: qc.get_content_summary(knowledgeBaseId=kb_id, contentId=dead))
    assert got == ("ResourceNotFoundException", "Content does not exist."), (
        f"GetContentSummary on deleted content: {got!r}"
    )
    got = _refusal(
        lambda: qc.update_content(knowledgeBaseId=kb_id, contentId=dead, revisionId=revision, title="Revived")
    )
    assert got == ("ResourceNotFoundException", "Content does not exist."), f"UpdateContent on deleted content: {got!r}"

    _wait_for(lambda: _named(qc, kb_id, doomed), lambda hits: hits == set(), "deleted content dropped from search")
    assert _named(qc, kb_id, kept) == {ids[kept]}, "the live sibling no longer answers its name search"
    alive = qc.get_content_summary(knowledgeBaseId=kb_id, contentId=ids[kept])["contentSummary"]
    assert (alive["name"], alive["status"]) == (kept, "ACTIVE"), f"live sibling summary is {alive!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
