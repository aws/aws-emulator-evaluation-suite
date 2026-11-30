"""search-content-unissued-next-token-rejected."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["wisdom"]


def _gone(undo, *missing: str):
    """Run ``undo`` as a teardown; only the resource's own not-found code counts as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _wait_for(read, done, *, budget_s: float = 90.0):
    """Repeat ``read`` until ``done`` holds for its answer; raise with the last answer on expiry."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"no converged answer within {budget_s}s; last {seen!r}")
        time.sleep(2)


def _put_document(ctx, wisdom, kb_id: str, body: bytes) -> str:
    """Upload ``body`` through the presigned URL the knowledge base hands out; return its upload id."""
    grant = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(grant["url"])
    headers = {**grant.get("headersToInclude", {}), **extra}
    put = urllib.request.Request(url, data=body, method="PUT", headers=headers)
    with urllib.request.urlopen(put, timeout=30) as answer:
        assert answer.status in (200, 201, 204), f"upload PUT answered HTTP {answer.status}"
    return grant["uploadId"]


@tags("dp:endpoint", "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SearchContent lists the content written just before it, refuses a nextToken it never issued
    with ValidationException, and the same search without the token still lists that content.
    """
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-kb-paging-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_gone(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                         "ResourceNotFoundException"))

    doc_name = ctx.unique_name("sim2real-article-")
    upload_id = _put_document(ctx, wisdom, kb_id, b"Reset a password from the account page.")
    content_id = wisdom.create_content(
        knowledgeBaseId=kb_id, name=doc_name, uploadId=upload_id, tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(_gone(
        lambda cid=content_id: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=cid),
        "ResourceNotFoundException"))

    by_name = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": doc_name}]}

    def search(**extra):
        return wisdom.search_content(knowledgeBaseId=kb_id, searchExpression=by_name, **extra)

    first = _wait_for(search, lambda r: any(
        s["contentId"] == content_id and s["status"] == "ACTIVE" for s in r["contentSummaries"]))
    names = [s["name"] for s in first["contentSummaries"]]
    assert names == [doc_name], f"expected exactly [{doc_name!r}] for the name filter, got {names!r}"
    assert "nextToken" not in first, f"a one-match search issued a nextToken: {first.get('nextToken')!r}"

    got = _refusal(lambda: search(nextToken="sim2real-never-issued-page-token"))
    assert got == ("ValidationException", "Invalid parameter"), (
        f"expected ('ValidationException', 'Invalid parameter') for an unissued token, got {got!r}")

    again = search()
    ids = [s["contentId"] for s in again["contentSummaries"]]
    assert ids == [content_id], f"after the refusal the search listed {len(ids)} item(s), wanted the one written"
    status = again["contentSummaries"][0]["status"]
    assert status == "ACTIVE", f"expected the listed content ACTIVE, got {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
