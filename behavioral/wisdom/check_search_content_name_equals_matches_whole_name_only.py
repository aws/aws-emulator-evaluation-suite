"""search-content-name-equals-matches-whole-name-only."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-name-equals-matches-whole-name-only"
GROUP = "data-plane"
SERVICES = ["wisdom"]

_TAG = {"sim2real": "search-content-name-equals"}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _put_document(ctx, wisdom, kb_id, body: bytes) -> str:
    """Upload ``body`` as plain text through the presigned URL and return its upload id."""
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(slot["url"])
    resp = requests.put(
        url, data=body, headers={**slot["headersToInclude"], **extra},
        verify=ctx.http_verify, timeout=30,
    )
    assert resp.status_code in (200, 204), f"presigned PUT answered {resp.status_code}: {resp.text[:200]!r}"
    return slot["uploadId"]


def _wait_active(wisdom, kb_id, content_id, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]["status"]
        if status in ("ACTIVE", "CREATE_FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"content never became ACTIVE; last status {status!r}"


def _names_for(wisdom, kb_id, value):
    found = []
    token = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = wisdom.search_content(
            knowledgeBaseId=kb_id,
            searchExpression={"filters": [{"field": "NAME", "operator": "EQUALS", "value": value}]},
            **kwargs,
        )
        found.extend(s["name"] for s in page["contentSummaries"])
        token = page.get("nextToken")
        if not token:
            return sorted(found)


def _searchable(wisdom, kb_id, value, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    while True:
        names = _names_for(wisdom, kb_id, value)
        if names or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A NAME EQUALS search returns only the content whose whole name matches: a longer name that
    starts with the searched one, a prefix of it, and an upper-cased copy all select nothing else.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kbeq-"), knowledgeBaseType="CUSTOM", tags=_TAG
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone_ok(lambda k=kb_id: wisdom.delete_knowledge_base(knowledgeBaseId=k),
                            "ResourceNotFoundException"))

    short = ctx.unique_name("sim2real-behav-doc-")
    longer = short + "-appendix"
    ids = {}
    for name, text in ((short, b"refund policy body"), (longer, b"refund appendix body")):
        upload_id = _put_document(ctx, wisdom, kb_id, text)
        cid = wisdom.create_content(
            knowledgeBaseId=kb_id, name=name, uploadId=upload_id, tags=_TAG
        )["content"]["contentId"]
        ctx.on_cleanup(_gone_ok(
            lambda k=kb_id, c=cid: wisdom.delete_content(knowledgeBaseId=k, contentId=c),
            "ResourceNotFoundException"))
        ids[name] = cid
    for cid in ids.values():
        _wait_active(wisdom, kb_id, cid)

    # The search index may trail GetContent; wait until each document is searchable at all.
    got_short = _searchable(wisdom, kb_id, short)
    assert got_short == [short], f"EQUALS on the shorter name returned {got_short!r}, expected only it"
    got_long = _searchable(wisdom, kb_id, longer)
    assert got_long == [longer], f"EQUALS on the longer name returned {got_long!r}, expected only it"
    got_prefix = _names_for(wisdom, kb_id, short[:-4])
    assert got_prefix == [], f"EQUALS on a prefix of both names returned {got_prefix!r}, expected none"
    got_upper = _names_for(wisdom, kb_id, short.upper())
    assert got_upper == [], f"EQUALS on the upper-cased name returned {got_upper!r}, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
