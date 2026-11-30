"""list-backlog-tasks-rejects-unissued-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-backlog-tasks-rejects-unissued-next-token"
GROUP = "backlog-listing"
SERVICES = ["devops-agent"]

FORGED_TOKEN = "sim2real-backlog-cursor-never-issued"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListBacklogTasks refuses a nextToken it never issued with a validation error under each sort
    order, while the same listing in that order without the token succeeds and lists no tasks for an
    agent space no task was ever created in.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-backlog-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    for order in ("ASC", "DESC"):
        control = client.list_backlog_tasks(agentSpaceId=space_id, limit=1, order=order)
        assert control["tasks"] == [], f"a fresh space listed {len(control['tasks'])} tasks in order {order}"
        assert "nextToken" not in control, f"an empty listing in order {order} carried a nextToken"
        got = _refusal(lambda o=order: client.list_backlog_tasks(
            agentSpaceId=space_id, limit=1, order=o, nextToken=FORGED_TOKEN))
        assert got == ("ValidationException", "Invalid pagination token format"), (
            f"an unissued nextToken with order {order} was answered with {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
