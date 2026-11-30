"""list-contents-pages-each-content-exactly-once."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contents-pages-each-content-exactly-once"
GROUP = "pagination"
SERVICES = ["qconnect"]

_DOCUMENTS = (b"billing faq", b"refund faq", b"login faq")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ListContents at one per page hands back each content of the knowledge base exactly once,
    following each page's nextToken until a page carries none.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-page-kb-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_drop(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id)))
    _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        "knowledge base ACTIVE",
    )

    created: dict[str, str] = {}
    for body in _DOCUMENTS:
        name = ctx.unique_name("sim2real-qc-page-doc-")
        upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
        url, route = ctx.endpoint_route(upload["url"])
        put = urllib.request.Request(
            url=url, data=body, method="PUT", headers={**upload["headersToInclude"], **route}
        )
        with urllib.request.urlopen(put, timeout=30) as resp:
            assert resp.status in (200, 204), f"document upload answered HTTP {resp.status}"
        cid = qc.create_content(
            knowledgeBaseId=kb_id, name=name, uploadId=upload["uploadId"],
            tags={"sim2real": CHECK},
        )["content"]["contentId"]
        ctx.on_cleanup(_drop(lambda c=cid: qc.delete_content(knowledgeBaseId=kb_id, contentId=c)))
        created[cid] = name

    def _one_page() -> dict:
        answer = qc.list_contents(knowledgeBaseId=kb_id, maxResults=100)
        return {c["contentId"]: c for c in answer["contentSummaries"]}

    whole = _wait_for(
        _one_page,
        lambda seen: set(seen) == set(created) and all(c["status"] == "ACTIVE" for c in seen.values()),
        "all three contents listed ACTIVE",
    )
    assert {cid: c["name"] for cid, c in whole.items()} == created, (
        "a single 100-entry page lists names that differ from the ones created"
    )

    order: list[str] = []
    token = None
    for _ in range(len(created) + 2):
        kwargs = {"knowledgeBaseId": kb_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = qc.list_contents(**kwargs)
        assert len(page["contentSummaries"]) <= 1, (
            f"a page of maxResults=1 held {len(page['contentSummaries'])} entries"
        )
        order.extend(c["contentId"] for c in page["contentSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"ListContents still returned a nextToken after {len(order)} entries")

    assert len(order) == len(set(order)), (
        f"the walk repeated an entry: {len(order)} entries, {len(set(order))} distinct"
    )
    assert set(order) == set(created), (
        f"the walk returned {len(set(order) & set(created))} of the {len(created)} contents "
        f"and {len(set(order) - set(created))} unknown id(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
