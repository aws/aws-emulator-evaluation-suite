"""search-content-next-token-it-never-issued-rejected."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-next-token-it-never-issued-rejected"
GROUP = "pagination"
SERVICES = ["qconnect"]

_FORGED_TOKEN = "c2VhcmNoLXBhZ2UtMg"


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


def _add_document(ctx, qc, kb_id: str, name: str, body: bytes) -> str:
    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, route = ctx.endpoint_route(upload["url"])
    put = urllib.request.Request(
        url=url, data=body, method="PUT", headers={**upload["headersToInclude"], **route}
    )
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert resp.status in (200, 204), f"document upload answered HTTP {resp.status}"
    content_id = qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=upload["uploadId"], tags={"sim2real": CHECK}
    )["content"]["contentId"]
    ctx.on_cleanup(
        _drop(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id))
    )
    _wait_for(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]["status"],
        lambda s: s == "ACTIVE",
        f"content {name} ACTIVE",
    )
    return content_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A one-match SearchContent page of one carries no nextToken, and the identical search given a
    token, whether invented or minted by ListContents for the same knowledge base, is refused.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-tok-kb-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_drop(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id)))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )

    first = ctx.unique_name("sim2real-qc-tok-a-")
    second = ctx.unique_name("sim2real-qc-tok-b-")
    first_id = _add_document(ctx, qc, kb_id, first, b"returns policy: thirty days")
    second_id = _add_document(ctx, qc, kb_id, second, b"shipping policy: five days")

    by_name = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": first}]}

    def _plain_search():
        return qc.search_content(knowledgeBaseId=kb_id, searchExpression=by_name, maxResults=1)

    control = _wait_for(
        _plain_search,
        lambda r: [c["contentId"] for c in r["contentSummaries"]] == [first_id],
        "the name search finding the first document",
    )
    assert "nextToken" not in control, (
        f"a one-match search with a page size of one carried a nextToken: {sorted(control)!r}"
    )

    head = _wait_for(
        lambda: qc.list_contents(knowledgeBaseId=kb_id, maxResults=1),
        lambda r: len(r["contentSummaries"]) == 1 and "nextToken" in r,
        "a first ListContents page of one with a nextToken",
    )
    list_token = head["nextToken"]
    tail = qc.list_contents(knowledgeBaseId=kb_id, maxResults=1, nextToken=list_token)
    walked = {c["contentId"] for c in head["contentSummaries"] + tail["contentSummaries"]}
    assert walked == {first_id, second_id}, (
        f"ListContents' own token led to {len(walked)} distinct id(s) over two pages, expected both"
    )

    got = _refusal(lambda: qc.search_content(
        knowledgeBaseId=kb_id, searchExpression=by_name, maxResults=1,
        nextToken=list_token
    ))
    assert got == ("ValidationException", "Invalid parameter"), (
        f"SearchContent given ListContents' token answered {got!r}"
    )

    got = _refusal(lambda: qc.search_content(
        knowledgeBaseId=kb_id, searchExpression=by_name, maxResults=1,
        nextToken=_FORGED_TOKEN
    ))
    assert got == ("ValidationException", "Invalid parameter"), (
        f"SearchContent given an invented token answered {got!r}"
    )

    again = _plain_search()
    assert "nextToken" not in again, f"the repeated search carried a nextToken: {sorted(again)!r}"
    hits = [c["contentId"] for c in again["contentSummaries"]]
    assert hits == [first_id], (
        f"after the refusals the token-less search returned {len(hits)} id(s), expected the first"
    )
    assert again["contentSummaries"][0]["name"] == first, (
        f"the summary names {again['contentSummaries'][0]['name']!r}, expected {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
