"""list-triggers-denied-once-agent-space-is-deleted."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-triggers-denied-once-agent-space-is-deleted"
GROUP = "triggers"
SERVICES = ["devops-agent"]

SPACE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SPACE_GONE_HEAD = "AgentSpace with agentSpaceId "
SPACE_GONE_TAIL = " not found."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, but it should have been refused: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListTriggers answers an empty list for a live agent space and, once that space is deleted,
    refuses the same request as access denied while GetAgentSpace reports the space not found.
    """
    agent = ctx.client("devops-agent")
    space_id = agent.create_agent_space(
        name=ctx.unique_name("sim2real-triggers-space-"), tags={"sim2real": "list-triggers"},
    )["agentSpace"]["agentSpaceId"]
    assert SPACE_ID.fullmatch(space_id), "CreateAgentSpace returned an agentSpaceId that is not a lowercase UUID"
    ctx.on_cleanup(_teardown(lambda s=space_id: agent.delete_agent_space(agentSpaceId=s), "ResourceNotFoundException"))

    live = agent.list_triggers(agentSpaceId=space_id, maxResults=10)
    assert live["items"] == [], f"a new agent space listed triggers {live['items']!r}"
    assert not live.get("nextToken"), f"an empty trigger list carried a nextToken {live.get('nextToken')!r}"

    agent.delete_agent_space(agentSpaceId=space_id)
    gone = _refusal(lambda: agent.get_agent_space(agentSpaceId=space_id))
    code, message = gone
    assert code == "ResourceNotFoundException", f"GetAgentSpace after the delete gave code {code!r}"
    assert message.startswith(SPACE_GONE_HEAD) and message.endswith(SPACE_GONE_TAIL), (
        f"GetAgentSpace after the delete gave message {message!r}"
    )
    named = message[len(SPACE_GONE_HEAD):-len(SPACE_GONE_TAIL)]
    assert SPACE_ID.fullmatch(named), "the not-found message named a malformed agentSpaceId"

    got = _refusal(lambda: agent.list_triggers(agentSpaceId=space_id, maxResults=10))
    assert got == ("AccessDeniedException", "Access denied"), f"ListTriggers on the deleted space gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
