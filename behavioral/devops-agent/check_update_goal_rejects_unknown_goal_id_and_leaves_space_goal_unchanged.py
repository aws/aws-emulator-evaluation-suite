"""update-goal-rejects-unknown-goal-id-and-leaves-space-goal-unchanged."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-goal-rejects-unknown-goal-id-and-leaves-space-goal-unchanged"
GROUP = "goal-listing"
SERVICES = ["devops-agent"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


def _space_cleanup(client, space_id: str):
    def _drop() -> None:
        try:
            client.delete_agent_space(agentSpaceId=space_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _drop


def _only_goal(client, space_id: str, budget_s: float = 120.0) -> dict:
    """The space's single goal, polled for until ListGoals lists one."""
    deadline = time.monotonic() + budget_s
    while True:
        goals = client.list_goals(agentSpaceId=space_id)["goals"]
        if goals:
            assert len(goals) == 1, f"a new agent space lists {len(goals)} goals: {goals!r}"
            return goals[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no goal listed in the new agent space within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateGoal on a well-formed goal id the agent space does not hold is refused with
    ResourceNotFoundException naming it, the space's own goal keeps its schedule, and the same
    update on that goal succeeds.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-dagent-goal-miss-"), tags={"sim2real": "goal-listing"},
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_space_cleanup(client, space_id))

    goal = _only_goal(client, space_id)
    assert goal["evaluationSchedule"]["state"] == "ENABLED", (
        f"default goal schedule {goal['evaluationSchedule']!r}"
    )

    unknown = f"goal-{uuid.uuid4()}"
    got = _refusal(lambda: client.update_goal(agentSpaceId=space_id, goalId=unknown,
                                              evaluationSchedule={"state": "DISABLED"}))
    assert got == ("ResourceNotFoundException", f"Goal {unknown} not found"), (
        f"UpdateGoal on an unknown goal id answered {got!r}"
    )

    still = client.list_goals(agentSpaceId=space_id)["goals"]
    assert [g["goalId"] for g in still] == [goal["goalId"]], (
        f"goal set changed after the refused update: {len(still)} goals"
    )
    assert still[0]["evaluationSchedule"]["state"] == "ENABLED", (
        f"the space's goal changed after the refused update: {still[0]['evaluationSchedule']!r}"
    )

    done = client.update_goal(agentSpaceId=space_id, goalId=goal["goalId"],
                              evaluationSchedule={"state": "DISABLED"})["goal"]
    assert done["evaluationSchedule"]["state"] == "DISABLED", (
        f"the same update on the space's own goal answered {done['evaluationSchedule']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
