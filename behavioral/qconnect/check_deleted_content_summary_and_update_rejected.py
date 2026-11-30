"""deleted-content-summary-and-update-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-content-summary-and-update-rejected"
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


def _summary_or_error(qc, kb_id: str, content_id: str):
    try:
        return qc.get_content_summary(knowledgeBaseId=kb_id, contentId=content_id)["contentSummary"]["status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _listed_ids(qc, kb_id: str) -> set:
    ids = set()
    for page in qc.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        ids.update(c["contentId"] for c in page["contentSummaries"])
    return ids


@tags("dp:endpoint", "plane:data", "axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once DeleteContent completes, the content leaves ListContents, and GetContentSummary,
    GetContent and UpdateContent on its id each answer ResourceNotFoundException.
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
    put = requests.put(ctx.endpoint_url(slot["url"]), data=b"Store hours are nine to five.\n",
                       headers=dict(slot["headersToInclude"]), verify=ctx.http_verify, timeout=30)
    assert put.status_code in (200, 204), f"upload PUT answered {put.status_code}: {put.text[:200]!r}"
    content_id = qc.create_content(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-qc-doc-"), uploadId=slot["uploadId"],
        title="Store hours", tags={"sim2real": CHECK},
    )["content"]["contentId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: _summary_or_error(qc, kb_id, content_id), lambda s: s == "ACTIVE", "content ACTIVE")
    assert content_id in _listed_ids(qc, kb_id), "ListContents does not list the live content"
    qc.update_content(knowledgeBaseId=kb_id, contentId=content_id, title="Store hours, weekdays")

    qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id)
    _wait_for(lambda: _summary_or_error(qc, kb_id, content_id),
              lambda s: s == "ResourceNotFoundException", "the deleted content's summary to be gone")

    code, message = _refusal(lambda: qc.get_content_summary(knowledgeBaseId=kb_id, contentId=content_id))
    assert (code, message) == ("ResourceNotFoundException", "Content does not exist."), (
        f"GetContentSummary on deleted content answered {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id))
    assert (code, message) == ("ResourceNotFoundException", "Content does not exist."), (
        f"GetContent on deleted content answered {code!r}: {message!r}"
    )
    code, message = _refusal(
        lambda: qc.update_content(knowledgeBaseId=kb_id, contentId=content_id, title="After deletion")
    )
    assert (code, message) == ("ResourceNotFoundException", "Content does not exist."), (
        f"UpdateContent on deleted content answered {code!r}: {message!r}"
    )
    remaining = _wait_for(lambda: _listed_ids(qc, kb_id), lambda ids: content_id not in ids,
                          "ListContents to drop the deleted content")
    assert content_id not in remaining, f"ListContents still lists the deleted content among {len(remaining)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
