"""update-goal-rejects-unknown-goal-id-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-goal-rejects-unknown-goal-id-rejected"
GROUP = "goals"
SERVICES = ["devops-agent"]

_GOAL_ID = r"goal-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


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


def _goals(client, space_id):
    """{goalId: schedule state} over every page of ListGoals."""
    seen, token = {}, None
    while True:
        page = client.list_goals(agentSpaceId=space_id, **({"nextToken": token} if token else {}))
        seen.update({g["goalId"]: g["evaluationSchedule"]["state"] for g in page["goals"]})
        token = page.get("nextToken")
        if not token:
            return seen


def _until(read, want, what, budget_s=60.0):
    """Poll read() until want(result) holds; raise naming the last result when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if want(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f} s; last read {result!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateGoal refuses a malformed goalId and a well-formed unknown one, changing no goal, while
    the same call on the goal a new agent space is given toggles its evaluation schedule.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-goal-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", space_id), (
        f"the agent space id ({len(space_id)} chars) does not match the AgentSpaceId pattern"
    )

    # A new agent space is given its goal shortly after creation.
    seeded = _until(lambda: _goals(client, space_id), bool, "a goal in the new agent space")
    goal_id, original = sorted(seeded.items())[0]
    assert re.fullmatch(_GOAL_ID, goal_id), f"the listed goal id ({len(goal_id)} chars) is not goal-<uuid>"
    flipped = {"ENABLED": "DISABLED", "DISABLED": "ENABLED"}[original]

    code, message = _refusal(lambda: client.update_goal(agentSpaceId=space_id, goalId="objective-1",
                                                        evaluationSchedule={"state": flipped}))
    assert (code, message) == ("ValidationException", (
        "1 validation error detected. Value at '/goalId' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: ^{_GOAL_ID}$"
    )), f"a non-goal id answered {code!r}: {message!r}"

    unknown = f"goal-{uuid.uuid4()}"
    for schedule in ({"evaluationSchedule": {"state": flipped}}, {}):
        code, message = _refusal(lambda s=schedule: client.update_goal(agentSpaceId=space_id, goalId=unknown,
                                                                       **s))
        assert code == "ResourceNotFoundException" and message.startswith("Goal ") and (
            message.endswith(" not found")
        ) and unknown in message, (
            f"an unknown goal id with {schedule!r} answered {code!r}: {message!r}"
        )

    after = _goals(client, space_id)
    assert unknown not in after and after.get(goal_id) == original, (
        f"after the refusals the goals read {after!r}; expected {goal_id!r} still {original!r}"
    )

    updated = client.update_goal(agentSpaceId=space_id, goalId=goal_id, evaluationSchedule={"state": flipped})
    got = (updated["goal"]["goalId"], updated["goal"]["evaluationSchedule"]["state"])
    assert got == (goal_id, flipped), f"the accepted update answered {got!r}"
    _until(lambda: _goals(client, space_id), lambda g: g.get(goal_id) == flipped,
           f"the goal's schedule read back as {flipped}")

    client.update_goal(agentSpaceId=space_id, goalId=goal_id, evaluationSchedule={"state": original})
    _until(lambda: _goals(client, space_id), lambda g: g.get(goal_id) == original,
           f"the goal's schedule read back as {original}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
