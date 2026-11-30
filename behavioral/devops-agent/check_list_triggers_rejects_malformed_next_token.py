"""list-triggers-rejects-malformed-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-triggers-rejects-malformed-next-token"
GROUP = "pagination"
SERVICES = ["devops-agent"]

# Within NextToken's documented length but not in the format of a pagination token.
_MALFORMED = "dW5pc3N1ZWQtdHJpZ2dlci1jdXJzb3I"


def _rejected(call):
    """The (code, message) pair call() is refused with; an accepted call raises."""
    try:
        returned = call()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected a refusal, got a response: {returned!r}")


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
    """ListTriggers answers a fresh agent space with an empty, final page, and refuses a
    nextToken that is not in pagination-token format rather than restarting the listing.
    """
    agent = ctx.client("devops-agent")
    space_id = agent.create_agent_space(
        name=ctx.unique_name("sim2real-trigger-cursor-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda sid=space_id: agent.delete_agent_space(agentSpaceId=sid),
                             "ResourceNotFoundException"))

    page = agent.list_triggers(agentSpaceId=space_id, maxResults=1)
    assert page["items"] == [], f"a fresh agent space already lists triggers: {page['items']!r}"
    assert "nextToken" not in page, f"an empty trigger listing offered another page: {page!r}"

    refusal = _rejected(lambda: agent.list_triggers(agentSpaceId=space_id, maxResults=1,
                                                    nextToken=_MALFORMED))
    assert refusal == ("ValidationException", "Invalid pagination token format"), (
        f"ListTriggers with a malformed nextToken answered {refusal!r}"
    )

    after = agent.list_triggers(agentSpaceId=space_id, maxResults=1)
    assert after["items"] == [] and "nextToken" not in after, (
        f"the refused page changed the tokenless listing: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
