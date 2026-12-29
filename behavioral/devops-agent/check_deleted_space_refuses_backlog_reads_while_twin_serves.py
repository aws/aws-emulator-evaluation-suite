"""deleted-space-refuses-backlog-reads-while-twin-serves."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-space-refuses-backlog-reads-while-twin-serves"
GROUP = "backlog"
SERVICES = ["devops-agent"]

# The documented agentSpaceId form: 1-64 letters, digits and hyphens.
_SPACE_ID = re.compile(r"[a-zA-Z0-9-]{1,64}")


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _undo(delete, missing_code: str):
    def run_undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return run_undo


def _space(ctx, client, label: str) -> str:
    name = ctx.unique_name(f"sim2real-behav-dvo-{label}-")
    space_id = client.create_agent_space(
        name=name, description="sim2real-behav space", tags={"sim2real": "behav"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_undo(lambda: client.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))
    assert isinstance(space_id, str) and _SPACE_ID.fullmatch(space_id), (
        f"CreateAgentSpace answered agentSpaceId {space_id!r}, not the documented id form"
    )
    return space_id


def _backlog_reads(client, space_id: str, task_id: str) -> dict:
    return {
        "ListBacklogTasks": lambda: client.list_backlog_tasks(agentSpaceId=space_id),
        "ListRecommendations": lambda: client.list_recommendations(agentSpaceId=space_id),
        "GetBacklogTask": lambda: client.get_backlog_task(agentSpaceId=space_id, taskId=task_id),
    }


def _deletion_visible(client, space_id: str) -> bool:
    """True once the space reads as not found and its backlog listing is refused."""
    for call, code in (
        (lambda: client.get_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"),
        (lambda: client.list_backlog_tasks(agentSpaceId=space_id), "AccessDeniedException"),
    ):
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            continue
        return False
    return True


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting an agent space closes its backlog and recommendation reads with AccessDenied,
    while a second space created beside it keeps serving the same reads.
    """
    client = ctx.client("devops-agent")
    doomed = _space(ctx, client, "doomed")
    twin = _space(ctx, client, "twin")
    task_id = ctx.unique_name("sim2real-behav-dvo-task-")

    for space_id in (doomed, twin):
        tasks = client.list_backlog_tasks(agentSpaceId=space_id)["tasks"]
        assert tasks == [], f"a new space listed tasks: {tasks!r}"
        recs = client.list_recommendations(agentSpaceId=space_id)["recommendations"]
        assert recs == [], f"a new space listed recommendations: {recs!r}"
        got = _refusal(lambda sid=space_id: client.get_backlog_task(agentSpaceId=sid, taskId=task_id))
        assert got == ("ResourceNotFoundException", f"Task not found: {task_id}"), (
            f"GetBacklogTask for an unknown task in a live space answered {got!r}"
        )

    client.delete_agent_space(agentSpaceId=doomed)
    # Deletion reaches the control and backlog stores asynchronously; poll until both refuse.
    deadline = time.monotonic() + 120
    attempt = 0
    while not _deletion_visible(client, doomed):
        attempt += 1
        if attempt >= 10 or time.monotonic() > deadline:
            raise AssertionError("the deleted space was still readable after the deletion window")
        time.sleep(min(2 ** attempt, 15))  # poll-interval: backoff from 2 s

    for op, call in _backlog_reads(client, doomed, task_id).items():
        got = _refusal(call)
        assert got == ("AccessDeniedException", "Access denied"), f"{op} on the deleted space answered {got!r}"

    gone = _refusal(lambda: client.get_agent_space(agentSpaceId=doomed))
    assert gone == ("ResourceNotFoundException", f"AgentSpace with agentSpaceId {doomed} not found."), (
        f"GetAgentSpace on the deleted space answered {gone!r}"
    )

    twin_tasks = client.list_backlog_tasks(agentSpaceId=twin)["tasks"]
    assert twin_tasks == [], f"the surviving space listed tasks: {twin_tasks!r}"
    twin_recs = client.list_recommendations(agentSpaceId=twin)["recommendations"]
    assert twin_recs == [], f"the surviving space listed recommendations: {twin_recs!r}"
    twin_read = client.get_agent_space(agentSpaceId=twin)["agentSpace"]
    assert twin_read["agentSpaceId"] == twin, f"the surviving space read back as {twin_read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
