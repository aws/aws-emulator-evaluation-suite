"""create-ai-agent-unknown-association-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ai-agent-unknown-association-type-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]


_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _uuid(value, what):
    """``value``, asserted to be the lowercase UUID the service returns as a resource id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"the {what} id is {value!r}, expected a UUID"
    return value


def _gone_ok(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _refusal(call, undo_accepted):
    """(code, message) of the ClientError ``call`` raises; an accepted call is undone, then raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    undo_accepted(answer)
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _wait_for(read, done, budget_s):
    """Re-read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"condition not reached within {budget_s}s; last value {value!r}")
        time.sleep(2)


def _manual_search(association_id, association_type):
    return {
        "manualSearchAIAgentConfiguration": {
            "associationConfigurations": [
                {
                    "associationId": association_id,
                    "associationType": association_type,
                    "associationConfigurationData": {
                        "knowledgeBaseAssociationConfigurationData": {"maxResults": 5}
                    },
                }
            ]
        }
    }


def _agent_names(qc, assistant_id):
    names = set()
    for page in qc.get_paginator("list_ai_agents").paginate(assistantId=assistant_id):
        names.update(a["name"] for a in page["aiAgentSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A MANUAL_SEARCH agent whose association configuration names type KNOWLEDGE_BASE is created,
    while an associationType outside that enum is refused with BadRequestException.
    """
    qc = ctx.client("qconnect")
    assistant_id = _uuid(qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-asst-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"], "assistant")
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    status = _wait_for(
        lambda: qc.get_assistant(assistantId=assistant_id)["assistant"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        120,
    )
    assert status == "ACTIVE", f"the assistant settled in {status!r}, expected ACTIVE"

    kb_id = _uuid(qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"), knowledgeBaseType="CUSTOM", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"], "knowledge base")
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    kb_status = _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        120,
    )
    assert kb_status == "ACTIVE", f"the knowledge base settled in {kb_status!r}, expected ACTIVE"

    association_id = _uuid(qc.create_assistant_association(
        assistantId=assistant_id,
        associationType="KNOWLEDGE_BASE",
        association={"knowledgeBaseId": kb_id},
        tags={"sim2real": CHECK},
    )["assistantAssociation"]["assistantAssociationId"], "assistant association")
    ctx.on_cleanup(
        _gone_ok(
            lambda: qc.delete_assistant_association(
                assistantId=assistant_id, assistantAssociationId=association_id
            ),
            "ResourceNotFoundException",
        )
    )

    kept_name = ctx.unique_name("sim2real-qc-agent-")
    agent = qc.create_ai_agent(
        assistantId=assistant_id,
        name=kept_name,
        type="MANUAL_SEARCH",
        configuration=_manual_search(association_id, "KNOWLEDGE_BASE"),
        visibilityStatus="SAVED",
        tags={"sim2real": CHECK},
    )["aiAgent"]
    agent_id = _uuid(agent["aiAgentId"], "AI agent")
    ctx.on_cleanup(
        _gone_ok(
            lambda: qc.delete_ai_agent(assistantId=assistant_id, aiAgentId=agent_id),
            "ResourceNotFoundException",
        )
    )
    echoed = agent["configuration"]["manualSearchAIAgentConfiguration"]["associationConfigurations"][0]
    assert echoed["associationType"] == "KNOWLEDGE_BASE", f"the agent holds {echoed!r}"

    refused_name = ctx.unique_name("sim2real-qc-agent-")
    got = _refusal(
        lambda: qc.create_ai_agent(
            assistantId=assistant_id,
            name=refused_name,
            type="MANUAL_SEARCH",
            configuration=_manual_search(association_id, "QUICK_RESPONSES"),
            visibilityStatus="SAVED",
            tags={"sim2real": CHECK},
        ),
        lambda a: ctx.on_cleanup(
            _gone_ok(
                lambda i=a["aiAgent"]["aiAgentId"]: qc.delete_ai_agent(assistantId=assistant_id, aiAgentId=i),
                "ResourceNotFoundException",
            )
        ),
    )
    assert got == ("BadRequestException", "Invalid request body"), f"associationType QUICK_RESPONSES gave {got!r}"

    names = _wait_for(lambda: _agent_names(qc, assistant_id), lambda n: kept_name in n, 240)
    assert refused_name not in names, (
        f"the refused agent name is listed on the assistant beside the accepted one: {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
