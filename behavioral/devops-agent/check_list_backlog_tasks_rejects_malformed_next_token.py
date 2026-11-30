"""list-backlog-tasks-rejects-malformed-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-backlog-tasks-rejects-malformed-next-token"
GROUP = "pagination"
SERVICES = ["devops-agent"]

# Within NextToken's 1..2048 length but not in the format of a pagination token.
_FORGED_TOKEN = "Zm9yZ2VkLXBhZ2luZy1jdXJzb3ItMDAwMQ"


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """Run undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListBacklogTasks lists a fresh agent space's empty backlog with no token, and refuses a
    nextToken that is not in pagination-token format instead of treating it as the first page.
    """
    da = ctx.client("devops-agent")
    space = da.create_agent_space(
        name=ctx.unique_name("sim2real-backlog-paging-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda s=space: da.delete_agent_space(agentSpaceId=s),
                             "ResourceNotFoundException"))

    first = da.list_backlog_tasks(agentSpaceId=space, limit=1)
    assert first["tasks"] == [], f"a fresh agent space listed backlog tasks: {first['tasks']!r}"
    assert "nextToken" not in first, f"an empty backlog still offered a next page: {first!r}"

    got = _refusal(lambda: da.list_backlog_tasks(agentSpaceId=space, limit=1,
                                                 nextToken=_FORGED_TOKEN))
    assert got == ("ValidationException", "Invalid pagination token format"), f"malformed nextToken answered {got!r}"

    again = da.list_backlog_tasks(agentSpaceId=space, limit=1)
    assert again["tasks"] == [] and "nextToken" not in again, (
        f"the tokenless listing changed after the refused page: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
