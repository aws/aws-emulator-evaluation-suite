"""retrieve-single-association-failure-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-single-association-failure-rejected"
GROUP = "data-plane"
SERVICES = ["qconnect"]

_QUERY = "Which warehouse ships orders placed after noon?"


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


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _settled_kb(qc, kb_id: str, budget_s: float) -> str:
    """The knowledge base status once it is no longer being created."""
    deadline = time.monotonic() + budget_s
    while True:
        status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
        if status != "CREATE_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"knowledge base still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retrieve naming one association fails as a 404 rather than a partial answer, and its message
    follows the association: an unindexed knowledge base while it exists, no association once deleted.
    """
    qc = ctx.client("qconnect")

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-r1-asst-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-r1-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    status = _settled_kb(qc, kb_id, _budget(ctx, 90.0, 30))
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

    def retrieve(*ids: str):
        return qc.retrieve(
            assistantId=assistant_id,
            retrievalQuery=_QUERY,
            retrievalConfiguration={"knowledgeSource": {"assistantAssociationIds": list(ids)}},
        )

    # Control: the same association beside a second id is answered, with the failure in errors[].
    other_id = str(uuid.uuid4())
    partial = retrieve(association_id, other_id)
    assert sorted(e["associationId"] for e in partial["errors"]) == sorted([association_id, other_id]), (
        f"the two-association Retrieve reported errors {partial['errors']!r}"
    )

    alone = _refusal(lambda: retrieve(association_id))
    assert alone == (404, "ResourceNotFoundException", "Associated knowledge base is not active."), (
        f"Retrieve over only the unindexed association answered {alone!r}"
    )
    kept = qc.get_assistant_association(assistantId=assistant_id, assistantAssociationId=association_id)
    assert kept["assistantAssociation"]["assistantAssociationId"] == association_id, (
        f"the refused Retrieve disturbed the association: {kept['assistantAssociation']!r}"
    )

    qc.delete_assistant_association(assistantId=assistant_id, assistantAssociationId=association_id)
    gone = _refusal(
        lambda: qc.get_assistant_association(assistantId=assistant_id, assistantAssociationId=association_id)
    )
    assert gone == (404, "ResourceNotFoundException", "Assistant Association does not exist."), (
        f"reading the deleted association answered {gone!r}"
    )
    after = _refusal(lambda: retrieve(association_id))
    assert after == (404, "ResourceNotFoundException", "Could not find Active Association of type KNOWLEDGE_BASE"), (
        f"Retrieve over the deleted association answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
