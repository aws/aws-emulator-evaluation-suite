"""search-content-expression-needs-exactly-one-filter-rejected."""
from __future__ import annotations

import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-content-expression-needs-exactly-one-filter-rejected"
GROUP = "search"
SERVICES = ["wisdom"]

_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id(value, what: str) -> str:
    """``value`` once it has the documented Wisdom UUID shape; fail naming ``what`` otherwise."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{what} is not a UUID: {value!r}"
    return value


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _until(probe, accept, *, what: str, budget_s: float):
    """Call ``probe`` until ``accept`` holds for its answer; raise naming ``what`` on expiry."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = probe()
        if accept(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2)


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _upload_text(ctx, wisdom, kb_id: str, text: str) -> str:
    """PUT ``text`` to the knowledge base's presigned upload URL and return the upload id."""
    grant = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    upload_id = grant["uploadId"]
    assert isinstance(upload_id, str) and 1 <= len(upload_id) <= 1200, (
        f"uploadId is not a non-empty token: {upload_id!r}")
    target, extra = ctx.endpoint_route(grant["url"])
    request = urllib.request.Request(
        target, data=text.encode(), method="PUT",
        headers={**grant.get("headersToInclude", {}), **extra})
    with urllib.request.urlopen(request, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert 200 <= resp.status < 300, f"the presigned PUT answered HTTP {resp.status}"
    return upload_id


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """SearchContent answers a one-filter NAME expression with the named content, but refuses an
    expression with no filter or with two filters with ValidationException, even when each names a
    content that exists.
    """
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-kb-filters-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _id(kb_id, "knowledgeBaseId")

    names: dict[str, str] = {}
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-filter-{label}-")
        upload_id = _upload_text(ctx, wisdom, kb_id, f"The {label} article explains badge renewal.")
        cid = wisdom.create_content(knowledgeBaseId=kb_id, name=name, uploadId=upload_id,
                                    tags={"sim2real": CHECK})["content"]["contentId"]
        ctx.on_cleanup(_teardown(
            lambda c=cid: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=c),
            "ResourceNotFoundException"))
        names[_id(cid, f"the {label} contentId")] = name
    assert len(names) == 2, f"two CreateContent calls returned {len(names)} distinct contentIds"

    def by(*wanted: str):
        return {"filters": [{"field": "NAME", "operator": "EQUALS", "value": w} for w in wanted]}

    def search(expression):
        return wisdom.search_content(knowledgeBaseId=kb_id, searchExpression=expression)

    for cid, name in names.items():
        hits = _until(lambda n=name: search(by(n))["contentSummaries"],
                      lambda h, c=cid: any(s["contentId"] == c and s["status"] == "ACTIVE" for s in h),
                      what=f"content {name!r} found ACTIVE by its name", budget_s=min(240.0, left / 3))
        assert [s["contentId"] for s in hits] == [cid], (
            f"a one-filter search for {name!r} listed {len(hits)} entries, expected only its content")

    none = _refused(lambda: search({"filters": []}))
    assert none == ("ValidationException", "Invalid parameter"), (
        f"an expression with no filter was answered {none!r}")

    both = _refused(lambda: search(by(*names.values())))
    assert both == ("ValidationException", "Invalid parameter"), (
        f"an expression with two NAME filters was answered {both!r}")

    for cid, name in names.items():
        after = search(by(name))["contentSummaries"]
        assert [s["contentId"] for s in after] == [cid], (
            f"after the refusals a search for {name!r} listed {len(after)} entries, expected its content")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
