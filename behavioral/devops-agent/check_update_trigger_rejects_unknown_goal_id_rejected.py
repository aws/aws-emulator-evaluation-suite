"""update-trigger-rejects-unknown-goal-id-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-trigger-rejects-unknown-goal-id-rejected"
GROUP = "triggers"
SERVICES = ["devops-agent"]

_GOAL_PATTERN_MESSAGE = (
    "1 validation error detected. Value at '/goalId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: "
    "^goal-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _names_goal(message, goal_id) -> bool:
    """The not-found wording: its fixed prefix, then the goal id asked for."""
    return message.startswith("Goal not found: ") and message.endswith(goal_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateTrigger checks the id against the goal-id pattern and answers a well-formed id that
    DeleteTrigger accepts with ResourceNotFoundException naming the goal, as GetTrigger then does.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-trig-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", space_id), (
        f"the agent space id ({len(space_id)} chars) does not match the AgentSpaceId pattern"
    )

    code, message = _refusal(lambda: client.update_trigger(agentSpaceId=space_id, triggerId="trigger-7",
                                                           status="DISABLED"))
    assert (code, message) == ("ValidationException", _GOAL_PATTERN_MESSAGE), (
        f"a non-goal trigger id answered {code!r}: {message!r}"
    )

    goal_id = f"goal-{uuid.uuid4()}"
    # Positive control: the trigger path accepts this goal-shaped id; deleting it succeeds empty.
    answer = client.delete_trigger(agentSpaceId=space_id, triggerId=goal_id)
    status = answer.pop("ResponseMetadata")["HTTPStatusCode"]
    assert (status, answer) == (200, {}), (
        f"DeleteTrigger of a goal-shaped id answered {status!r} with {answer!r}"
    )

    code, message = _refusal(lambda: client.update_trigger(agentSpaceId=space_id, triggerId=goal_id,
                                                           status="DISABLED"))
    assert code == "ResourceNotFoundException" and _names_goal(message, goal_id), (
        f"an unknown goal id answered {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: client.get_trigger(agentSpaceId=space_id, triggerId=goal_id))
    assert code == "ResourceNotFoundException" and _names_goal(message, goal_id), (
        f"reading the refused trigger answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
