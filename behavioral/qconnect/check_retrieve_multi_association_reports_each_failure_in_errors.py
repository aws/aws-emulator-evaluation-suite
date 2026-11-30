"""retrieve-multi-association-reports-each-failure-in-errors."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-multi-association-reports-each-failure-in-errors"
GROUP = "data-plane"
SERVICES = ["qconnect"]

_QUERY = "How long is the return window for a damaged kettle?"
_KB_NOT_SERVING = "Associated knowledge base does not exist or is not active."
_UNKNOWN_ASSOCIATION = "Could not find the specified association."


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _kb_status(qc, kb_id: str, budget_s: float) -> str:
    """Poll the knowledge base until it leaves CREATE_IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
        if status != "CREATE_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"knowledge base still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retrieve over several associations answers 200 and lists each one that failed in errors[],
    keyed by its id with its own code and message, instead of failing the whole request.
    """
    qc = ctx.client("qconnect")

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-retr-asst-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-retr-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    status = _kb_status(qc, kb_id, _budget(ctx, 90.0, 30))
    assert status == "ACTIVE", f"the custom knowledge base settled at {status!r}, expected 'ACTIVE'"

    association_id = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
    )["assistantAssociation"]["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(
                assistantId=assistant_id, assistantAssociationId=association_id
            ),
            "ResourceNotFoundException",
        )
    )

    stranger_id = str(uuid.uuid4())
    answer = qc.retrieve(
        assistantId=assistant_id,
        retrievalQuery=_QUERY,
        retrievalConfiguration={"knowledgeSource": {"assistantAssociationIds": [association_id, stranger_id]}},
    )
    assert answer["results"] == [], f"no association could serve the query, yet results={answer['results']!r}"
    reported = {e["associationId"]: (e["code"], e["message"]) for e in answer["errors"]}
    assert len(answer["errors"]) == 2, (
        f"expected one errors[] entry per requested association, got {answer['errors']!r}"
    )
    assert reported.get(association_id) == ("RESOURCE_NOT_FOUND", _KB_NOT_SERVING), (
        f"the association to the unindexed knowledge base was reported as {reported.get(association_id)!r}"
    )
    assert reported.get(stranger_id) == ("RESOURCE_NOT_FOUND", _UNKNOWN_ASSOCIATION), (
        f"the association id the assistant never had was reported as {reported.get(stranger_id)!r}"
    )

    # The per-association failure leaves the association itself in place and usable.
    held = qc.get_assistant_association(assistantId=assistant_id, assistantAssociationId=association_id)[
        "assistantAssociation"
    ]
    assert held["associationData"]["knowledgeBaseAssociation"]["knowledgeBaseId"] == kb_id, (
        f"the association now points at {held['associationData']!r}, expected the check's knowledge base"
    )
    listed = qc.list_assistant_associations(assistantId=assistant_id)["assistantAssociationSummaries"]
    assert [a["assistantAssociationId"] for a in listed] == [association_id], (
        f"the assistant lists {len(listed)} association(s) after Retrieve, expected exactly its one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
