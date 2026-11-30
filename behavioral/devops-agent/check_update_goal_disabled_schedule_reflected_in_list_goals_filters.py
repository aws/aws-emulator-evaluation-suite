"""update-goal-disabled-schedule-reflected-in-list-goals-filters."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-goal-disabled-schedule-reflected-in-list-goals-filters"
GROUP = "goal-schedule"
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


def _goals(client, space_id, **filters):
    """Every goal ListGoals returns for the filters, across all pages, keyed by goalId."""
    found, token = {}, None
    while True:
        kwargs = dict(filters, agentSpaceId=space_id, limit=50)
        if token:
            kwargs["nextToken"] = token
        page = client.list_goals(**kwargs)
        found.update((g["goalId"], g) for g in page["goals"])
        token = page.get("nextToken")
        if not token:
            return found


def _poll(read, done, what, budget_s=60.0):
    """read() until done(value) holds; raise naming what never happened."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(2)


def _assert_filters_partition(client, space_id, everything):
    """Each status and goalType filter returns exactly the unfiltered goals carrying that value."""
    for field, values in (("status", ("ACTIVE", "PAUSED", "COMPLETE")),
                          ("goalType", ("CUSTOMER_DEFINED", "ONCALL_REPORT"))):
        for value in values:
            expected = {g for g, v in everything.items() if v[field] == value}
            got = set(_goals(client, space_id, **{field: value}))
            assert got == expected, (
                f"ListGoals {field}={value} returned {len(got)} goals, expected {len(expected)}"
            )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListGoals' status and goalType filters each return exactly the matching goals of the
    unfiltered list, and a schedule UpdateGoal disables is what ListGoals then reports.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    everything = _poll(lambda: _goals(client, space_id), bool, "the new space to list its goals")
    enabled = sorted(g for g, v in everything.items()
                     if v.get("evaluationSchedule", {}).get("state") == "ENABLED")
    assert enabled, f"no goal with an enabled schedule among {len(everything)} goals"
    goal_id = enabled[0]
    before = everything[goal_id]
    _assert_filters_partition(client, space_id, everything)

    updated = client.update_goal(agentSpaceId=space_id, goalId=goal_id,
                                 evaluationSchedule={"state": "DISABLED"})["goal"]
    assert updated["goalId"] == goal_id, "UpdateGoal answered for a different goal"
    assert updated["evaluationSchedule"]["state"] == "DISABLED", (
        f"UpdateGoal did not report the disabled schedule: {updated['evaluationSchedule']!r}"
    )

    listed = _poll(lambda: _goals(client, space_id),
                   lambda gs: gs.get(goal_id, {}).get("evaluationSchedule", {}).get("state") == "DISABLED",
                   "ListGoals to report the disabled schedule")
    after = listed[goal_id]
    assert after["evaluationSchedule"].get("expression") == before["evaluationSchedule"].get("expression"), (
        f"disabling the schedule changed its expression: {after['evaluationSchedule']!r}"
    )
    assert (after["title"], after["content"], after["goalType"], after["status"]) == (
        before["title"], before["content"], before["goalType"], before["status"]
    ), f"disabling the schedule changed the goal itself: status {before['status']!r} -> {after['status']!r}"
    assert set(listed) == set(everything), (
        f"the update changed the goal set: {len(everything)} before, {len(listed)} after"
    )
    _assert_filters_partition(client, space_id, listed)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
