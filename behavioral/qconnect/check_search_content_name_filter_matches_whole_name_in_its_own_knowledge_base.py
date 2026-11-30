"""search-content-name-filter-matches-whole-name-in-its-own-knowledge-base."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-name-filter-matches-whole-name-in-its-own-knowledge-base"
GROUP = "query-semantics"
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


def _custom_kb(ctx, qc, label: str) -> str:
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name(f"sim2real-qc-{label}-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_drop(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id)))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        f"knowledge base {label} ACTIVE",
    )
    return kb_id


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SearchContent NAME EQUALS filter matches the whole name exactly, not a prefix, an extension
    or another case, and only inside the knowledge base searched.
    """
    qc = ctx.client("qconnect")
    home = _custom_kb(ctx, qc, "home")
    other = _custom_kb(ctx, qc, "other")

    name = ctx.unique_name("sim2real-qc-exact-doc-")
    upload = qc.start_content_upload(knowledgeBaseId=home, contentType="text/plain")
    url, route = ctx.endpoint_route(upload["url"])
    put = urllib.request.Request(
        url=url, data=b"store hours: nine to five on weekdays", method="PUT",
        headers={**upload["headersToInclude"], **route},
    )
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert resp.status in (200, 204), f"document upload answered HTTP {resp.status}"
    content_id = qc.create_content(
        knowledgeBaseId=home, name=name, uploadId=upload["uploadId"], tags={"sim2real": CHECK}
    )["content"]["contentId"]
    ctx.on_cleanup(_drop(lambda: qc.delete_content(knowledgeBaseId=home, contentId=content_id)))
    _wait_for(
        lambda: qc.get_content(knowledgeBaseId=home, contentId=content_id)["content"]["status"],
        lambda s: s == "ACTIVE",
        "content ACTIVE",
    )

    def _ids(kb_id: str, value: str) -> list[str]:
        expr = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": value}]}
        answer = qc.search_content(knowledgeBaseId=kb_id, searchExpression=expr)
        return [c["contentId"] for c in answer["contentSummaries"]]

    exact = _wait_for(lambda: _ids(home, name), lambda ids: ids == [content_id],
                      "the exact-name search finding the content")
    assert exact == [content_id], f"the exact name found {len(exact)} id(s)"

    for label, value in (
        ("a prefix", name[:-4]),
        ("the name extended", name + "x"),
        ("the upper-cased name", name.upper()),
    ):
        hits = _ids(home, value)
        assert hits == [], f"searching {label} ({value!r}) found {len(hits)} content(s), expected none"

    elsewhere = _ids(other, name)
    assert elsewhere == [], (
        f"a second knowledge base's search found {len(elsewhere)} content(s) under the name"
    )

    still = _ids(home, name)
    assert still == [content_id], f"the exact name now finds {len(still)} id(s), expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
