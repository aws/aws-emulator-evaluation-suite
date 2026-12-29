"""search-content-list-contents-page-token-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-list-contents-page-token-rejected"
GROUP = "pagination"
SERVICES = ["wisdom"]

_TAGS = {"sim2real": "search-content-foreign-token"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of the refusal ``call`` meets; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _until(read, ready, *, budget_s: float):
    """Call ``read`` until ``ready`` holds for its answer; raise with the last answer on expiry."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"not reached within {budget_s:.0f}s; last answer {seen!r}")
        time.sleep(2)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _store_text(ctx, wisdom, kb_id: str, text: bytes) -> str:
    """PUT ``text`` to a fresh upload slot of the knowledge base and return the slot's id."""
    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, route = ctx.endpoint_route(slot["url"])
    request = urllib.request.Request(
        url, data=text, method="PUT", headers={**slot.get("headersToInclude", {}), **route}
    )
    with urllib.request.urlopen(
        request, timeout=30, context=_ssl_context(ctx.http_verify)
    ) as reply:
        assert reply.status in (200, 201, 204), f"upload slot PUT answered HTTP {reply.status}"
    return slot["uploadId"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A nextToken ListContents issued pages ListContents on, but SearchContent refuses it with
    ValidationException, and the same search without it still lists the content written.
    """
    wisdom = ctx.client("wisdom")
    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(10.0, min(120.0, left / 4))

    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-kb-tok-"), knowledgeBaseType="CUSTOM", tags=_TAGS
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda k=kb_id: wisdom.delete_knowledge_base(knowledgeBaseId=k),
                             "ResourceNotFoundException"))

    written = {}
    for label, text in (("alpha", b"Shipping times by region."), ("beta", b"Returning an order.")):
        name = ctx.unique_name(f"sim2real-guide-{label}-")
        upload_id = _store_text(ctx, wisdom, kb_id, text)
        cid = wisdom.create_content(
            knowledgeBaseId=kb_id, name=name, uploadId=upload_id, tags=_TAGS
        )["content"]["contentId"]
        ctx.on_cleanup(_teardown(
            lambda k=kb_id, c=cid: wisdom.delete_content(knowledgeBaseId=k, contentId=c),
            "ResourceNotFoundException"))
        written[cid] = name
    for cid in written:
        status = _until(
            lambda c=cid: wisdom.get_content(knowledgeBaseId=kb_id, contentId=c)["content"]["status"],
            lambda s: s in ("ACTIVE", "CREATE_FAILED"), budget_s=wait_s)
        assert status == "ACTIVE", f"content did not become ACTIVE; status {status!r}"

    # Both contents must be listed before a one-item page can carry a token.
    first = _until(lambda: wisdom.list_contents(knowledgeBaseId=kb_id, maxResults=1),
                   lambda p: "nextToken" in p, budget_s=wait_s)
    assert len(first["contentSummaries"]) == 1, (
        f"maxResults=1 returned {len(first['contentSummaries'])} summaries")
    token = first["nextToken"]
    second = wisdom.list_contents(knowledgeBaseId=kb_id, maxResults=1, nextToken=token)
    paged = {s["contentId"] for s in first["contentSummaries"] + second["contentSummaries"]}
    assert paged == set(written), (
        f"two one-item ListContents pages listed {len(paged)} of the {len(written)} written contents, "
        f"{len(paged & set(written))} of them written by this run")
    assert "nextToken" not in second, "the last ListContents page still carried a nextToken"

    target_id = next(iter(written))
    by_name = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": written[target_id]}]}

    def search(**extra):
        return wisdom.search_content(knowledgeBaseId=kb_id, searchExpression=by_name, **extra)

    listed = _until(search, lambda r: any(
        s["contentId"] == target_id for s in r["contentSummaries"]), budget_s=wait_s)
    ids = [s["contentId"] for s in listed["contentSummaries"]]
    assert ids == [target_id], f"the name search listed {len(ids)} summaries, wanted only the one named"

    got = _refused(lambda: search(nextToken=token))
    assert got == ("ValidationException", "Invalid parameter"), (
        f"expected ('ValidationException', 'Invalid parameter') for a ListContents token, got {got!r}")

    again = search()
    names = [s["name"] for s in again["contentSummaries"]]
    assert names == [written[target_id]], (
        f"after the refusal the name search listed {names!r}, wanted [{written[target_id]!r}]")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
