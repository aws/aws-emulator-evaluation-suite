"""update-goal-rejects-unknown-and-malformed-goal-ids."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-goal-rejects-unknown-and-malformed-goal-ids"
GROUP = "goal-schedule"
SERVICES = ["devops-agent"]

GOAL_ID_PATTERN = "^goal-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"


def _refused(call):
    """(code, message) of the refusal call() raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {reply!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedules(client, space_id):
    """goalId -> evaluationSchedule state for every goal in the space."""
    states, token = {}, None
    while True:
        kwargs = {"agentSpaceId": space_id, "limit": 50}
        if token:
            kwargs["nextToken"] = token
        page = client.list_goals(**kwargs)
        states.update((g["goalId"], g.get("evaluationSchedule", {}).get("state")) for g in page["goals"])
        token = page.get("nextToken")
        if not token:
            return states


def _wait_for(read, done, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {budget_s}s waiting for {what}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateGoal refuses a well-formed goalId the space does not hold with ResourceNotFoundException
    and a malformed one with ValidationException, and neither refusal touches the space's real goal.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    states = _wait_for(lambda: _schedules(client, space_id),
                       lambda s: "ENABLED" in s.values(), "a goal with an enabled schedule")
    real_goal = sorted(g for g, state in states.items() if state == "ENABLED")[0]

    control = client.update_goal(agentSpaceId=space_id, goalId=real_goal,
                                 evaluationSchedule={"state": "DISABLED"})["goal"]
    assert control["evaluationSchedule"]["state"] == "DISABLED", (
        f"the positive control did not disable the schedule: {control['evaluationSchedule']!r}"
    )
    settled = _wait_for(lambda: _schedules(client, space_id),
                        lambda s: s.get(real_goal) == "DISABLED", "the control's schedule to read DISABLED")

    unknown = "goal-00000000-0000-0000-0000-000000000000"
    assert unknown not in settled, "the space unexpectedly holds the all-zero goal id"
    got = _refused(lambda: client.update_goal(agentSpaceId=space_id, goalId=unknown,
                                              evaluationSchedule={"state": "ENABLED"}))
    assert got == ("ResourceNotFoundException", f"Goal {unknown} not found"), f"unknown goal id: {got!r}"

    got = _refused(lambda: client.update_goal(agentSpaceId=space_id, goalId="not-a-goal",
                                              evaluationSchedule={"state": "ENABLED"}))
    assert got == ("ValidationException", (
        "1 validation error detected. Value at '/goalId' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {GOAL_ID_PATTERN}"
    )), f"malformed goal id: {got!r}"

    final = _schedules(client, space_id)
    assert final == settled, (
        f"a refused update changed the space's goals: {sorted(settled.values())!r} -> {sorted(final.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
