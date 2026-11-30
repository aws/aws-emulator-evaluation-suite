"""list-goals-rejects-unissued-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-goals-rejects-unissued-next-token"
GROUP = "goal-listing"
SERVICES = ["devops-agent"]

FORGED_TOKEN = "sim2real-goal-page-that-was-never-issued"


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


def _all_goals(client, space_id: str, **filters) -> list[dict]:
    """Every goal ListGoals returns for the space and ``filters``, following issued tokens."""
    goals: list[dict] = []
    kwargs = {"agentSpaceId": space_id, **filters}
    for _ in range(20):
        resp = client.list_goals(**kwargs)
        goals.extend(resp["goals"])
        if not resp.get("nextToken"):
            return goals
        kwargs["nextToken"] = resp["nextToken"]
    raise AssertionError("ListGoals kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListGoals refuses a nextToken it never issued with a validation error, alone and beside each
    filter, while each tokenless listing succeeds and a status or goalType filter returns only the
    matching goals of the space, every one the unfiltered listings around it show.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-goals-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    first = client.list_goals(agentSpaceId=space_id, limit=1)
    assert len(first["goals"]) <= 1, f"a page with limit=1 listed {len(first['goals'])} goals"
    got = _refusal(lambda: client.list_goals(agentSpaceId=space_id, limit=1, nextToken=FORGED_TOKEN))
    assert got == ("ValidationException", "Invalid pagination token format"), (
        f"an unissued nextToken was answered with {got!r}"
    )

    for field, value in (("status", "ACTIVE"), ("goalType", "CUSTOMER_DEFINED")):
        # The service may seed goals into a new space, so the filtered listing is bracketed by two
        # unfiltered ones: it holds every match the earlier one shows and nothing the later one lacks.
        before = {g["goalId"] for g in _all_goals(client, space_id) if g[field] == value}
        listed = _all_goals(client, space_id, **{field: value})
        after = {g["goalId"]: g for g in _all_goals(client, space_id)}
        off = sorted({g[field] for g in listed} - {value})
        assert not off, f"{field}={value} also listed goals with {field} {off!r}"
        listed_ids = {g["goalId"] for g in listed}
        assert before <= listed_ids, f"{field}={value} omitted {len(before - listed_ids)} matching goals"
        assert listed_ids <= set(after), f"{field}={value} listed {len(listed_ids - set(after))} unknown goals"
        assert all(after[g][field] == value for g in listed_ids), f"{field}={value} listed a non-matching goal"
        filtered = _refusal(lambda f=field, v=value: client.list_goals(
            agentSpaceId=space_id, nextToken=FORGED_TOKEN, **{f: v}))
        assert filtered == ("ValidationException", "Invalid pagination token format"), (
            f"an unissued nextToken beside {field}={value} was answered with {filtered!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
