"""retrieve-every-association-unknown-rejected-in-errors."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-every-association-unknown-rejected-in-errors"
GROUP = "partial-batch"
SERVICES = ["qconnect"]

_QUESTION = "Which warehouse ships orders to Alaska?"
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
    """Retrieve whose every association is unknown still answers the call: no results, and one
    RESOURCE_NOT_FOUND entry in errors per requested association.
    """
    qc = ctx.client("qconnect")
    marker = {"sim2real": CHECK}

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-ar-asst-"), type="AGENT", tags=marker
    )["assistant"]["assistantId"]
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-ar-kb-"),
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

    def retrieve(ids):
        return qc.retrieve(
            assistantId=assistant_id,
            retrievalQuery=_QUESTION,
            retrievalConfiguration={"knowledgeSource": {"assistantAssociationIds": ids}},
        )

    # Positive control: with the live association in the request, only the unknown one is refused.
    first_unknown = str(uuid.uuid4())
    control = _poll(
        lambda: retrieve([association_id, first_unknown]),
        lambda r: [e["associationId"] for e in r.get("errors", [])] == [first_unknown],
        _budget_s(ctx, 180),
    )
    control_ids = [e["associationId"] for e in control.get("errors", [])]
    assert control_ids == [first_unknown], (
        f"with the live association present, {len(control_ids)} entry(ies) were refused; "
        f"the live one among them: {association_id in control_ids!r}"
    )

    second_unknown = str(uuid.uuid4())
    refused_all = retrieve([first_unknown, second_unknown])
    assert refused_all["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a request refusing every entry answered HTTP {refused_all['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert refused_all["results"] == [], (
        f"a request with no known association returned {len(refused_all['results'])} result(s)"
    )
    errors = refused_all.get("errors", [])
    by_id = {e["associationId"]: e for e in errors}
    assert len(errors) == 2 and set(by_id) == {first_unknown, second_unknown}, (
        f"expected one error per unknown entry, got {len(errors)} error(s) naming "
        f"{len(set(by_id) & {first_unknown, second_unknown})} of the 2 requested ids"
    )
    for entry in errors:
        assert entry["code"] == "RESOURCE_NOT_FOUND", f"refused entry code was {entry['code']!r}"
        assert entry["message"] == _NOT_FOUND_MSG, f"refused entry message was {entry['message']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
