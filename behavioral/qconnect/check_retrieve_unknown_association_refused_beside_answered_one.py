"""retrieve-unknown-association-refused-beside-answered-one."""
from __future__ import annotations

import time
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-unknown-association-refused-beside-answered-one"
GROUP = "partial-batch"
SERVICES = ["qconnect"]

_PASSAGE = "Store credit issued for a returned blender expires after ninety days."
_QUESTION = "When does blender store credit expire?"
_NOT_FOUND_MSG = "Could not find the specified association."
_INGEST_BUDGET_S = 900


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s`` or what the check has left, keeping a margin for its teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 90.0))


def _poll(read, done, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)`` or the budget runs out; the last value either way."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(pause_s)
        value = read()
    return value


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Retrieve over a live and an unknown association answers the live one's passage in results
    and refuses only the unknown entry in errors, with RESOURCE_NOT_FOUND and its message.
    """
    qc = ctx.client("qconnect")
    marker = {"sim2real": CHECK}

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-pb-asst-"), type="AGENT", tags=marker
    )["assistant"]["assistantId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-pb-kb-"),
        knowledgeBaseType="CUSTOM",
        vectorIngestionConfiguration={"chunkingConfiguration": {"chunkingStrategy": "NONE"}},
        tags=marker,
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    kb_status = _poll(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s != "CREATE_IN_PROGRESS",
        _budget_s(ctx, 120),
    )
    assert kb_status == "ACTIVE", f"knowledge base settled in {kb_status!r}, expected 'ACTIVE'"

    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    put_url, route_headers = ctx.endpoint_route(upload["url"])
    put = urllib.request.Request(
        url=put_url,
        data=_PASSAGE.encode(),
        method="PUT",
        headers={**dict(upload["headersToInclude"]), **route_headers},
    )
    with urllib.request.urlopen(put, timeout=30) as resp:
        assert resp.status == 200, f"content upload answered HTTP {resp.status!r}, expected 200"
    content_id = qc.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-qc-pb-doc-"),
        uploadId=upload["uploadId"],
        tags=marker,
    )["content"]["contentId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
            "ResourceNotFoundException",
        )
    )

    association_id = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags=marker,
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(
                assistantId=assistant_id, assistantAssociationId=association_id
            ),
            "ResourceNotFoundException",
        )
    )

    ingestion = _poll(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"].get("ingestionStatus"),
        lambda s: s in ("SYNC_SUCCESS", "SYNC_FAILED"),
        _budget_s(ctx, _INGEST_BUDGET_S),
        pause_s=10.0,
    )
    assert ingestion == "SYNC_SUCCESS", f"ingestion settled in {ingestion!r}, expected 'SYNC_SUCCESS'"

    def retrieve(ids):
        return qc.retrieve(
            assistantId=assistant_id,
            retrievalQuery=_QUESTION,
            retrievalConfiguration={"knowledgeSource": {"assistantAssociationIds": ids}},
        )

    # Positive control: the live association alone answers the uploaded passage.
    alone = _poll(
        lambda: retrieve([association_id]),
        lambda r: bool(r["results"]),
        _budget_s(ctx, _INGEST_BUDGET_S),
        pause_s=10.0,
    )
    alone_texts = [r["contentText"] for r in alone["results"]]
    assert alone_texts == [_PASSAGE], f"the live association alone answered {alone_texts!r}"
    assert not alone.get("errors"), f"the live association alone carried errors {alone.get('errors')!r}"

    unknown_id = str(uuid.uuid4())
    mixed = retrieve([association_id, unknown_id])

    answered = [(r["associationId"], r["referenceType"], r["contentText"]) for r in mixed["results"]]
    assert answered == [(association_id, "KNOWLEDGE_BASE", _PASSAGE)], (
        f"results beside the refused entry were {len(answered)} row(s): "
        f"{[(a == association_id, t, c) for a, t, c in answered]!r} as (own association, type, text)"
    )
    errors = mixed.get("errors", [])
    assert len(errors) == 1, f"expected exactly the unknown entry refused, got {len(errors)} error(s)"
    refused = errors[0]
    assert refused["associationId"] == unknown_id, (
        "the refused entry names an association other than the unknown one "
        f"(names the live one: {refused['associationId'] == association_id!r})"
    )
    assert refused["code"] == "RESOURCE_NOT_FOUND", f"refused entry code was {refused['code']!r}"
    assert refused["message"] == _NOT_FOUND_MSG, f"refused entry message was {refused['message']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
