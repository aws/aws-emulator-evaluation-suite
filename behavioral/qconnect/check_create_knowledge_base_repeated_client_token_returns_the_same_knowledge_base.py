"""create-knowledge-base-repeated-client-token-returns-the-same-knowledge-base."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-knowledge-base-repeated-client-token-returns-the-same-knowledge-base"
GROUP = "idempotency"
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


def _ids_named(qc, name: str) -> list[str]:
    """Every knowledge base id ListKnowledgeBases reports under ``name``, across all pages."""
    ids: list[str] = []
    token = None
    while True:
        page = qc.list_knowledge_bases(**({"nextToken": token} if token else {}))
        ids.extend(k["knowledgeBaseId"] for k in page["knowledgeBaseSummaries"] if k["name"] == name)
        token = page.get("nextToken")
        if not token:
            return ids


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKnowledgeBase repeated with the same clientToken and identical parameters returns the
    first call's knowledge base, and ListKnowledgeBases then holds exactly one under that name.
    """
    qc = ctx.client("qconnect")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    name = ctx.unique_name("sim2real-behav-qc-idem-")
    token = str(uuid.uuid4())
    request = {
        "name": name,
        "knowledgeBaseType": "CUSTOM",
        "description": "Idempotent create probe",
        "clientToken": token,
        "tags": {"sim2real": "idempotency"},
    }

    first = qc.create_knowledge_base(**request)["knowledgeBase"]
    first_id = first["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda k=first_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                             "ResourceNotFoundException"))

    second = qc.create_knowledge_base(**request)["knowledgeBase"]
    second_id = second["knowledgeBaseId"]
    if second_id != first_id:
        ctx.on_cleanup(_teardown(lambda k=second_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                                 "ResourceNotFoundException"))
    assert second_id == first_id, (
        f"the repeated create returned a different knowledge base ({second_id!r} vs {first_id!r})"
    )
    assert second["knowledgeBaseArn"] == first["knowledgeBaseArn"], (
        f"the repeated create returned ARN {second['knowledgeBaseArn']!r}, first was {first['knowledgeBaseArn']!r}"
    )
    assert (second["name"], second["description"]) == (name, request["description"]), (
        f"the repeated create described {second['name']!r} / {second['description']!r}"
    )

    read = _wait_for(lambda: qc.get_knowledge_base(knowledgeBaseId=first_id)["knowledgeBase"],
                     lambda k: k["status"] == "ACTIVE", "the knowledge base", budget)
    assert read["name"] == name, f"GetKnowledgeBase returned name {read['name']!r}, created {name!r}"

    listed = _wait_for(lambda: _ids_named(qc, name), lambda ids: first_id in ids,
                       "the knowledge base listing", budget)
    assert listed == [first_id], (
        f"ListKnowledgeBases holds {len(listed)} knowledge base(s) named {name!r}; expected only the first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
