"""deleted-content-leaves-search-and-frees-its-name."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-content-leaves-search-and-frees-its-name"
GROUP = "content"
SERVICES = ["qconnect"]

_MISSING = ("ResourceNotFoundException", "Content does not exist.")
_NAME_TAKEN = ("ConflictException", "Name is already in use")


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _undo(fn, *missing: str):
    """Cleanup that calls ``fn``; only the listed codes are taken as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _wait(ctx, read, done, what: str, budget: float = 120.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + _budget(ctx, budget, 30)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _add_document(ctx, qc, kb_id: str, name: str, text: str) -> str:
    """Upload ``text`` through the presigned URL and create content ``name`` from it."""
    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    url, extra = ctx.endpoint_route(upload["url"])
    put = urllib.request.Request(
        url, data=text.encode(), method="PUT", headers={**upload["headersToInclude"], **extra}
    )
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert 200 <= resp.status < 300, f"upload PUT answered {resp.status}"
    return qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=upload["uploadId"], tags={"sim2real": CHECK}
    )["content"]["contentId"]


def _named(qc, kb_id: str, name: str) -> list[tuple[str, str]]:
    """(contentId, status) of every search hit for ``name``, across pages."""
    hits, token = [], None
    expr = {"filters": [{"field": "NAME", "operator": "EQUALS", "value": name}]}
    while True:
        kwargs = {"knowledgeBaseId": kb_id, "searchExpression": expr, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = qc.search_content(**kwargs)
        hits += [(c["contentId"], c["status"]) for c in page["contentSummaries"]]
        token = page.get("nextToken")
        if not token:
            return hits


def _status(qc, kb_id: str, content_id: str) -> str:
    return qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]["status"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Deleting uploaded content removes it from name search and makes reads and a second delete
    answer not-found; the name, refused to new content while the first is live, then carries new
    content under a different id.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_undo(lambda k=kb_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                         "ResourceNotFoundException"))
    kb_state = _wait(
        ctx, lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s != "CREATE_IN_PROGRESS", "knowledge base stayed CREATE_IN_PROGRESS")
    assert kb_state == "ACTIVE", f"knowledge base ended {kb_state!r}, expected ACTIVE"

    name = ctx.unique_name("sim2real-behav-doc-")
    first = _add_document(ctx, qc, kb_id, name, "Returns are accepted within thirty days.")
    ctx.on_cleanup(_undo(lambda c=first: qc.delete_content(knowledgeBaseId=kb_id, contentId=c),
                         "ResourceNotFoundException"))
    state = _wait(ctx, lambda: _status(qc, kb_id, first),
                  lambda s: s != "CREATE_IN_PROGRESS", "content stayed CREATE_IN_PROGRESS")
    assert state == "ACTIVE", f"uploaded content ended {state!r}, expected ACTIVE"
    hits = _wait(ctx, lambda: _named(qc, kb_id, name), lambda h: h, "search never found the content")
    assert hits == [(first, "ACTIVE")], f"search by name returned {hits!r}"

    held = _refused(lambda: _add_document(ctx, qc, kb_id, name, "Refunds take five days."))
    assert held == _NAME_TAKEN, f"CreateContent under the live name answered {held!r}"
    hits = _named(qc, kb_id, name)
    assert hits == [(first, "ACTIVE")], f"search after the refused create returned {hits!r}"

    qc.delete_content(knowledgeBaseId=kb_id, contentId=first)
    gone = _wait(ctx, lambda: _refused_or_status(qc, kb_id, first),
                 lambda g: isinstance(g, tuple), "deleted content stayed readable")
    assert gone == _MISSING, f"GetContent on deleted content answered {gone!r}"
    left = _wait(ctx, lambda: _named(qc, kb_id, name), lambda h: not h,
                 "search still lists the deleted content")
    assert left == [], f"search returned {left!r} after the delete"
    again = _refused(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=first))
    assert again == _MISSING, f"deleting the content a second time answered {again!r}"

    second = _add_document(ctx, qc, kb_id, name, "Exchanges are accepted within sixty days.")
    ctx.on_cleanup(_undo(lambda c=second: qc.delete_content(knowledgeBaseId=kb_id, contentId=c),
                         "ResourceNotFoundException"))
    assert second != first, "content created under a freed name reused the deleted content's id"
    state = _wait(ctx, lambda: _status(qc, kb_id, second),
                  lambda s: s != "CREATE_IN_PROGRESS", "new content stayed CREATE_IN_PROGRESS")
    assert state == "ACTIVE", f"content under the freed name ended {state!r}, expected ACTIVE"
    hits = _wait(ctx, lambda: _named(qc, kb_id, name), lambda h: h, "search never found new content")
    assert hits == [(second, "ACTIVE")], f"search by the freed name returned {hits!r}"


def _refused_or_status(qc, kb_id: str, content_id: str):
    """The refusal GetContent answers, or the status string while the content is still readable."""
    try:
        return _status(qc, kb_id, content_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
