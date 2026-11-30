"""list-goals-reflects-goal-schedule-disabled-by-update-goal."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-goals-reflects-goal-schedule-disabled-by-update-goal"
GROUP = "goal-listing"
SERVICES = ["devops-agent"]


def _space_cleanup(client, space_id: str):
    def _drop() -> None:
        try:
            client.delete_agent_space(agentSpaceId=space_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _drop


def _goals_when(client, space_id: str, ready, budget_s: float = 120.0, **filters) -> list:
    """ListGoals (every page) polled until ``ready(goals)`` holds; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        goals, kwargs = [], {"agentSpaceId": space_id, **filters}
        for _ in range(10):
            resp = client.list_goals(**kwargs)
            goals.extend(resp["goals"])
            if not resp.get("nextToken"):
                break
            kwargs["nextToken"] = resp["nextToken"]
        if ready(goals):
            return goals
        if time.monotonic() > deadline:
            raise AssertionError(f"ListGoals {filters!r} never reached the expected state: {goals!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A new agent space lists one ONCALL_REPORT goal with an enabled schedule; after UpdateGoal
    disables it, ListGoals and its status and goalType filters list that goal disabled, otherwise kept.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-dagent-goals-"), tags={"sim2real": "goal-listing"},
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_space_cleanup(client, space_id))

    before = _goals_when(client, space_id, lambda gs: len(gs) > 0)
    assert len(before) == 1, f"a new agent space lists {len(before)} goals: {before!r}"
    goal = before[0]
    assert goal["goalType"] == "ONCALL_REPORT", f"default goal type {goal['goalType']!r}"
    assert goal["status"] == "ACTIVE", f"default goal status {goal['status']!r}"
    assert goal["evaluationSchedule"]["state"] == "ENABLED", (
        f"default goal schedule {goal['evaluationSchedule']!r}"
    )
    goal_id = goal["goalId"]

    updated = client.update_goal(agentSpaceId=space_id, goalId=goal_id,
                                 evaluationSchedule={"state": "DISABLED"})["goal"]
    assert updated["goalId"] == goal_id, "UpdateGoal answered for a different goal"
    assert updated["evaluationSchedule"]["state"] == "DISABLED", (
        f"UpdateGoal answered schedule {updated['evaluationSchedule']!r}"
    )

    def _disabled(goals):
        return [g for g in goals if g["goalId"] == goal_id
                and g["evaluationSchedule"]["state"] == "DISABLED"]

    after = _goals_when(client, space_id, _disabled)
    assert [g["goalId"] for g in after] == [goal_id], (
        f"ListGoals after the update lists {len(after)} goals, expected only the updated one"
    )
    listed = after[0]
    assert listed["evaluationSchedule"].get("expression") == goal["evaluationSchedule"].get("expression"), (
        f"schedule expression changed: {goal['evaluationSchedule']!r} -> {listed['evaluationSchedule']!r}"
    )
    for field in ("title", "content", "status", "goalType", "createdAt"):
        assert listed[field] == goal[field], f"{field} changed: {goal[field]!r} -> {listed[field]!r}"
    assert listed["updatedAt"] >= goal["updatedAt"], (
        f"updatedAt moved backwards: {goal['updatedAt']!r} -> {listed['updatedAt']!r}"
    )

    active = _goals_when(client, space_id, _disabled, status="ACTIVE")
    assert [g["goalId"] for g in active] == [goal_id], f"status=ACTIVE lists {active!r}"
    oncall = _goals_when(client, space_id, _disabled, goalType="ONCALL_REPORT")
    assert [g["goalId"] for g in oncall] == [goal_id], f"goalType=ONCALL_REPORT lists {oncall!r}"
    paused = client.list_goals(agentSpaceId=space_id, status="PAUSED")["goals"]
    assert paused == [], f"status=PAUSED lists the active goal: {paused!r}"
    customer = client.list_goals(agentSpaceId=space_id, goalType="CUSTOMER_DEFINED")["goals"]
    assert customer == [], f"goalType=CUSTOMER_DEFINED lists the on-call goal: {customer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
