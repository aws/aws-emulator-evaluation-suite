"""delete-trigger-of-unknown-goal-id-succeeds-without-effect."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-trigger-of-unknown-goal-id-succeeds-without-effect"
GROUP = "triggers"
SERVICES = ["devops-agent"]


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


def _goal_states(client, space_id):
    """{goalId: evaluation schedule state} over every page of ListGoals."""
    states, token = {}, None
    while True:
        page = client.list_goals(agentSpaceId=space_id, **({"nextToken": token} if token else {}))
        states.update({g["goalId"]: g["evaluationSchedule"]["state"] for g in page["goals"]})
        token = page.get("nextToken")
        if not token:
            return states


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteTrigger is idempotent: a well-formed goal id that names no trigger is deleted with an
    empty success, again on repeat, GetTrigger then finds no such id, and the goal the new space
    was given is still listed unchanged.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-deltrig-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", space_id), (
        f"the agent space id ({len(space_id)} chars) does not match the AgentSpaceId pattern"
    )

    # The service gives a new space a goal shortly after creation; it is the control below.
    deadline = time.monotonic() + 60
    while not (before := _goal_states(client, space_id)):
        if time.monotonic() > deadline:
            raise AssertionError("the new agent space lists no goal after 60 s")
        time.sleep(2)

    goal_id = f"goal-{uuid.uuid4()}"
    for attempt in (1, 2):
        answer = client.delete_trigger(agentSpaceId=space_id, triggerId=goal_id)
        status = answer["ResponseMetadata"]["HTTPStatusCode"]
        answer.pop("ResponseMetadata")
        assert (status, answer) == (200, {}), f"delete {attempt} answered {status!r} with {answer!r}"

    code, message = _refusal(lambda: client.get_trigger(agentSpaceId=space_id, triggerId=goal_id))
    assert code == "ResourceNotFoundException" and message.startswith("Goal not found: ") and (
        message.endswith(goal_id)
    ), f"reading the deleted id answered {code!r}: {message!r}"
    after = _goal_states(client, space_id)
    assert after == before, f"the space's goals read {after!r} after the deletes, {before!r} before"

    code, message = _refusal(lambda: client.delete_trigger(agentSpaceId=space_id, triggerId="trigger-7"))
    assert (code, message) == ("ValidationException", (
        "1 validation error detected. Value at '/goalId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: "
        "^goal-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )), f"a non-goal trigger id answered {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
