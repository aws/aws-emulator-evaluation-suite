"""create-ai-agent-tool-override-json-path-over-4096-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ai-agent-tool-override-json-path-over-4096-characters-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]

_JSON_PATH_MAX = 4096
_MODEL = "global.anthropic.claude-sonnet-4-5-20250929-v1:0"
_PROMPT = (
    "system: You route a support conversation to the tool that can answer it.\n"
    "messages:\n"
    "- '{{$.conversationHistory}}'\n"
)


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


def _segments(branch, lengths):
    """Property names under one branch, each ``branch`` + an index padded to its length."""
    return [f"{branch}{i:02d}".ljust(n, "k") for i, n in enumerate(lengths)]


# Property names are capped at 64 characters, so a long path nests many of them. Both paths are
# 64 segments deep and differ by one character in their next-to-last segment: 4096 and 4097.
_AT_LIMIT = _segments("a", [64] * 62 + [60, 3])
_OVER_LIMIT = _segments("b", [64] * 62 + [61, 3])


def _json_path(segments):
    return "$" + "".join("." + s for s in segments)


def _schema():
    """An input schema declaring both nested paths, so the two requests differ only in jsonPath."""
    root = {"type": "object", "properties": {}}
    for segments in (_AT_LIMIT, _OVER_LIMIT):
        node = root
        for depth, name in enumerate(segments):
            leaf = depth == len(segments) - 1
            child = {"type": "string"} if leaf else {"type": "object", "properties": {}}
            node["properties"][name] = child
            node = child
    return root


def _orchestration(instance_arn, prompt_id, path):
    return {
        "orchestrationAIAgentConfiguration": {
            "orchestrationAIPromptId": prompt_id,
            "connectInstanceArn": instance_arn,
            "toolConfigurations": [
                {
                    "toolName": "lookup_ticket",
                    "toolType": "RETURN_TO_CONTROL",
                    "inputSchema": _schema(),
                    "overrideInputValues": [
                        {"jsonPath": path, "value": {"constant": {"type": "STRING", "value": "open"}}}
                    ],
                }
            ]
        }
    }


def _agents(qc, assistant_id):
    """The assistant's agents by name, as ListAIAgents summarizes them, over every page."""
    agents = {}
    for page in qc.get_paginator("list_ai_agents").paginate(assistantId=assistant_id):
        agents.update((a["name"], a) for a in page["aiAgentSummaries"])
    return agents


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tool override jsonPath of 4096 characters is stored on the agent exactly, while one of
    4097 is refused with BadRequestException and creates no agent.
    """
    qc = ctx.client("qconnect")
    connect = ctx.client("connect")
    instance = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-qc-inst-").lower(),
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = _uuid(instance["Id"], "Connect instance")
    ctx.on_cleanup(
        _gone_ok(lambda: connect.delete_instance(InstanceId=instance_id), "ResourceNotFoundException")
    )
    instance_arn = instance["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{instance_id}", instance_arn
    ), f"the Connect instance ARN is {instance_arn!r}"
    state = _wait_for(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"),
        300,
    )
    assert state == "ACTIVE", f"the Connect instance settled in {state!r}, expected ACTIVE"

    created = qc.create_assistant(
        name=ctx.unique_name("sim2real-qc-asst-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]
    assistant_id = _uuid(created["assistantId"], "assistant")
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:wisdom:{re.escape(ctx.region)}:{ctx.account}:assistant/{assistant_id}",
        created["assistantArn"],
    ), f"the assistant ARN is {created['assistantArn']!r}"
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_assistant(assistantId=assistant_id), "ResourceNotFoundException")
    )
    status = _wait_for(
        lambda: qc.get_assistant(assistantId=assistant_id)["assistant"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        120,
    )
    assert status == "ACTIVE", f"the assistant settled in {status!r}, expected ACTIVE"
    link_id = _uuid(connect.create_integration_association(
        InstanceId=instance_id,
        IntegrationType="WISDOM_ASSISTANT",
        IntegrationArn=created["assistantArn"],
    )["IntegrationAssociationId"], "integration association")
    ctx.on_cleanup(
        _gone_ok(
            lambda: connect.delete_integration_association(
                InstanceId=instance_id, IntegrationAssociationId=link_id
            ),
            "ResourceNotFoundException",
        )
    )

    prompt_id = _uuid(qc.create_ai_prompt(
        assistantId=assistant_id,
        name=ctx.unique_name("sim2real-qc-prompt-"),
        type="ORCHESTRATION",
        templateType="TEXT",
        templateConfiguration={"textFullAIPromptEditTemplateConfiguration": {"text": _PROMPT}},
        visibilityStatus="PUBLISHED",
        modelId=_MODEL,
        apiFormat="MESSAGES",
        tags={"sim2real": CHECK},
    )["aiPrompt"]["aiPromptId"], "AI prompt")
    ctx.on_cleanup(
        _gone_ok(
            lambda: qc.delete_ai_prompt(assistantId=assistant_id, aiPromptId=prompt_id),
            "ResourceNotFoundException",
        )
    )

    at_limit = _json_path(_AT_LIMIT)
    kept_name = ctx.unique_name("sim2real-qc-agent-")
    agent = qc.create_ai_agent(
        assistantId=assistant_id,
        name=kept_name,
        type="ORCHESTRATION",
        configuration=_orchestration(instance_arn, prompt_id, at_limit),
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
    listed = _wait_for(lambda: _agents(qc, assistant_id), lambda a: kept_name in a, 300)
    tool = listed[kept_name]["configuration"]["orchestrationAIAgentConfiguration"]["toolConfigurations"][0]
    held = tool["overrideInputValues"][0]["jsonPath"]
    assert held == at_limit, (
        f"the stored jsonPath is {len(held)} characters, expected the {_JSON_PATH_MAX} sent"
    )

    refused_name = ctx.unique_name("sim2real-qc-agent-")
    got = _refusal(
        lambda: qc.create_ai_agent(
            assistantId=assistant_id,
            name=refused_name,
            type="ORCHESTRATION",
            configuration=_orchestration(instance_arn, prompt_id, _json_path(_OVER_LIMIT)),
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
    assert got == ("BadRequestException", "Invalid request body"), f"a 4097-character jsonPath gave {got!r}"

    names = _wait_for(lambda: _agents(qc, assistant_id), lambda a: kept_name in a, 300)
    assert refused_name not in names, (
        f"the refused agent name is listed on the assistant beside the accepted one: {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
