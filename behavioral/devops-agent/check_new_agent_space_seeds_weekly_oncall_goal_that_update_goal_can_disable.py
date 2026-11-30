"""new-agent-space-seeds-weekly-oncall-goal-that-update-goal-can-disable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-agent-space-seeds-weekly-oncall-goal-that-update-goal-can-disable"
GROUP = "goals"
SERVICES = ["devops-agent"]

SPACE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
GOAL_ID = re.compile(r"goal-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _goals(client, space_id, **filters):
    found = []
    token = None
    while True:
        kwargs = {"agentSpaceId": space_id, **filters}
        if token:
            kwargs["nextToken"] = token
        page = client.list_goals(**kwargs)
        found.extend(page["goals"])
        token = page.get("nextToken")
        if not token:
            return found


def _await_goals(client, space_id, budget_s=60.0):
    """The space's goals, polled until at least one is listed: seeding may lag the create."""
    deadline = time.monotonic() + budget_s
    while True:
        goals = _goals(client, space_id)
        if goals:
            return goals
        if time.monotonic() > deadline:
            raise AssertionError(f"no goal was listed for the new agent space within {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A new agent space carries one ACTIVE on-call report goal on an enabled rate(7 days) schedule;
    UpdateGoal disables that schedule in place, and an unknown goal id is refused as not found.
    """
    agent = ctx.client("devops-agent")
    space_id = agent.create_agent_space(
        name=ctx.unique_name("sim2real-goal-space-"), tags={"sim2real": "seeded-goal"},
    )["agentSpace"]["agentSpaceId"]
    assert SPACE_ID.fullmatch(space_id), "CreateAgentSpace returned an agentSpaceId that is not a lowercase UUID"
    ctx.on_cleanup(_teardown(lambda s=space_id: agent.delete_agent_space(agentSpaceId=s), "ResourceNotFoundException"))
    space_arn = f"arn:aws:aidevops:{ctx.region}:{ctx.account}:agentspace/{space_id}"

    goals = _await_goals(agent, space_id)
    assert len(goals) == 1, f"a new agent space listed {len(goals)} goals, expected exactly one"
    goal = goals[0]
    goal_id = goal["goalId"]
    assert GOAL_ID.fullmatch(goal_id), "the seeded goal has a goalId not shaped goal-<uuid>"
    assert goal["goalType"] == "ONCALL_REPORT", f"seeded goal type {goal['goalType']!r}"
    assert goal["status"] == "ACTIVE", f"seeded goal status {goal['status']!r}"
    assert goal["agentSpaceArn"] == space_arn, "seeded goal names a different agent space ARN"
    assert goal["evaluationSchedule"] == {"state": "ENABLED", "expression": "rate(7 days)"}, (
        f"seeded schedule {goal['evaluationSchedule']!r}"
    )

    oncall = [g["goalId"] for g in _goals(agent, space_id, goalType="ONCALL_REPORT")]
    assert oncall == [goal_id], f"the ONCALL_REPORT filter listed {len(oncall)} goal(s), expected the seeded one"
    customer = _goals(agent, space_id, goalType="CUSTOMER_DEFINED")
    assert customer == [], f"the CUSTOMER_DEFINED filter listed {len(customer)} goal(s), expected none"

    updated = agent.update_goal(agentSpaceId=space_id, goalId=goal_id, evaluationSchedule={"state": "DISABLED"})
    assert updated["goal"]["goalId"] == goal_id, "UpdateGoal answered for a different goal"
    assert updated["goal"]["evaluationSchedule"] == {"state": "DISABLED", "expression": "rate(7 days)"}, (
        f"UpdateGoal answered schedule {updated['goal']['evaluationSchedule']!r}"
    )

    reread = {g["goalId"]: g for g in _goals(agent, space_id)}
    assert set(reread) == {goal_id}, f"after UpdateGoal the space lists {len(reread)} goal(s), expected the same one"
    assert reread[goal_id]["evaluationSchedule"] == {"state": "DISABLED", "expression": "rate(7 days)"}, (
        f"ListGoals shows schedule {reread[goal_id]['evaluationSchedule']!r} after disabling it"
    )
    assert reread[goal_id]["status"] == "ACTIVE", (
        f"disabling the schedule moved the goal status to {reread[goal_id]['status']!r}"
    )

    unknown = "goal-00000000-0000-0000-0000-000000000000"
    assert GOAL_ID.fullmatch(unknown) and unknown != goal_id, "the unknown goal id must share the seeded id shape"
    got = _refusal(lambda: agent.update_goal(agentSpaceId=space_id, goalId=unknown,
                                             evaluationSchedule={"state": "DISABLED"}))
    assert got == ("ResourceNotFoundException", f"Goal {unknown} not found"), f"UpdateGoal on an unknown id gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
