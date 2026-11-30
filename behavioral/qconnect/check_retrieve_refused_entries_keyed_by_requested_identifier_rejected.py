"""retrieve-refused-entries-keyed-by-requested-identifier-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-refused-entries-keyed-by-requested-identifier-rejected"
GROUP = "partial-batch"
SERVICES = ["qconnect"]

_QUESTION = "Is gift wrapping available for bulk orders?"
_NOT_FOUND_MSG = "Could not find the specified association."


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
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _poll(read, done, budget_s: float, pause_s: float = 3.0):
    """Read until ``done(value)`` or the budget runs out; the last value either way."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(pause_s)
        value = read()
    return value


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a five-entry Retrieve each refused entry comes back once in errors under the identifier it
    was requested by, an ARN kept as that ARN, and the live association is never among them.
    """
    qc = ctx.client("qconnect")
    marker = {"sim2real": CHECK}

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-key-asst-"), type="AGENT", tags=marker
    )["assistant"]["assistantId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-key-kb-"),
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

    association = qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags=marker,
    )["assistantAssociation"]
    association_id = association["assistantAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_assistant_association(
                assistantId=assistant_id, assistantAssociationId=association_id
            ),
            "ResourceNotFoundException",
        )
    )

    def retrieve(ids):
        return qc.retrieve(
            assistantId=assistant_id,
            retrievalQuery=_QUESTION,
            retrievalConfiguration={"knowledgeSource": {"assistantAssociationIds": ids}},
        )

    unknown = [str(uuid.uuid4()) for _ in range(4)]
    # An unknown association under this assistant, written in ARN form.
    unknown_arn = association["assistantAssociationArn"].replace(association_id, unknown[1])
    assert unknown_arn != association["assistantAssociationArn"], "association ARN does not carry its id"

    # Positive control: the live association is accepted once it is visible to Retrieve.
    control = _poll(
        lambda: retrieve([association_id, unknown[0]]),
        lambda r: [e["associationId"] for e in r.get("errors", [])] == [unknown[0]],
        _budget_s(ctx, 180),
    )
    control_ids = [e["associationId"] for e in control.get("errors", [])]
    assert control_ids == [unknown[0]], (
        f"with the live association present, {len(control_ids)} entry(ies) were refused; "
        f"the live one among them: {association_id in control_ids!r}"
    )

    requested = [unknown[0], association_id, unknown_arn, unknown[2], unknown[3]]
    answer = retrieve(requested)
    errors = answer.get("errors", [])
    keys = sorted(e["associationId"] for e in errors)
    expected = sorted([unknown[0], unknown_arn, unknown[2], unknown[3]])
    assert keys == expected, (
        f"{len(errors)} error(s) for 4 refused entries; "
        f"keyed by the requested ARN: {unknown_arn in keys!r}, by its bare id: {unknown[1] in keys!r}, "
        f"live association among them: {association_id in keys!r}, "
        f"uuid-keyed matches: {len(set(keys) & {unknown[0], unknown[2], unknown[3]})} of 3"
    )
    for entry in errors:
        assert entry["code"] == "RESOURCE_NOT_FOUND", f"refused entry code was {entry['code']!r}"
        assert entry["message"] == _NOT_FOUND_MSG, f"refused entry message was {entry['message']!r}"
    stray = [r for r in answer["results"] if r["associationId"] != association_id]
    assert stray == [], f"{len(stray)} result(s) attributed to an association that was refused"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
