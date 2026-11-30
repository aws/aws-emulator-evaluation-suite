"""create-content-eleven-metadata-entries-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-content-eleven-metadata-entries-rejected"
GROUP = "content"
SERVICES = ["qconnect"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_for(read, done, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _names(qc, kb_id: str) -> list:
    out = []
    for page in qc.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        out.extend(c["name"] for c in page["contentSummaries"])
    return out


@tags("dp:endpoint", "plane:data", "axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateContent holds content metadata to at most 10 entries: 11 is refused and creates
    nothing, and the same upload with exactly 10 entries is accepted and read back intact.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s == "ACTIVE", "knowledge base ACTIVE")

    slot = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    put = requests.put(ctx.endpoint_url(slot["url"]), data=b"Gift cards never expire.\n",
                       headers=dict(slot["headersToInclude"]), verify=ctx.http_verify, timeout=30)
    assert put.status_code in (200, 204), f"upload PUT answered {put.status_code}: {put.text[:200]!r}"

    name = ctx.unique_name("sim2real-qc-doc-")
    eleven = {f"attr{i:02d}": f"value{i}" for i in range(11)}
    ten = {k: eleven[k] for k in sorted(eleven)[:10]}

    code, message = _refusal(lambda: qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=slot["uploadId"], metadata=eleven, tags={"sim2real": CHECK},
    ))
    # AWS renders the refused map in its own fixed key order, not the request's.
    rendered = ", ".join(f"{k}={eleven[k]}" for k in [f"attr{i:02d}" for i in (9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 10)])
    expected = (
        f"1 validation error detected: Value '{{{rendered}}}' at 'metadata' failed to satisfy "
        "constraint: Member must have length less than or equal to 10"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"CreateContent with 11 metadata entries answered {code!r}: {message!r}"
    )
    assert name not in _names(qc, kb_id), "the refused CreateContent still listed a content of that name"

    content_id = qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=slot["uploadId"], metadata=ten, tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
                             "ResourceNotFoundException"))
    summary = _wait_for(
        lambda: qc.get_content_summary(knowledgeBaseId=kb_id, contentId=content_id)["contentSummary"],
        lambda s: s["status"] == "ACTIVE", "content ACTIVE",
    )
    assert summary["metadata"] == ten, f"10-entry metadata read back as {summary['metadata']!r}"
    assert summary["name"] == name, f"content name read back as {summary['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
