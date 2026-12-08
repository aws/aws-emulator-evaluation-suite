"""tag-resource-merges-into-agent-space-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-merges-into-agent-space-tags"
GROUP = "state"
SERVICES = ["securityagent"]

_SPACE_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _discard(sa, space_id: str) -> None:
    """Remove the agent space; an id that no longer exists counts as removed."""
    try:
        sa.delete_agent_space(agentSpaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _tags_once_equal(sa, arn: str, want: dict, budget_s: float) -> dict:
    """Read the tag map until it equals ``want`` or the budget ends; return the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = sa.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource merges into an agent space's tags: a new key is added, an existing key takes
    the new value, an untouched key keeps its value, and the space itself is unchanged.

    Reference: https://docs.aws.amazon.com/securityagent/latest/APIReference/API_TagResource.html
    """
    sa = ctx.client("securityagent")
    name = ctx.unique_name("sim2real-tg-")
    description = "agent space whose tags are merged"

    out = sa.create_agent_space(
        name=name, description=description, tags={"sim2real": CHECK, "phase": "draft"}
    )
    space_id = out["agentSpaceId"]
    ctx.on_cleanup(lambda sid=space_id: _discard(sa, sid))
    assert _SPACE_ID.match(space_id), f"agentSpaceId has an unexpected shape: {space_id!r}"

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    arn = f"arn:{partition}:securityagent:{ctx.region}:{ctx.account}:agent-space/{space_id}"
    budget = max(20.0, min(60.0, ctx.time_left() / 4))

    before = _tags_once_equal(sa, arn, {"sim2real": CHECK, "phase": "draft"}, budget)
    assert before == {"sim2real": CHECK, "phase": "draft"}, f"creation tags listed as {before!r}"

    sa.tag_resource(resourceArn=arn, tags={"phase": "final", "owner-team": "blue"})
    want = {"sim2real": CHECK, "phase": "final", "owner-team": "blue"}
    after = _tags_once_equal(sa, arn, want, budget)
    assert after == want, f"after TagResource the tags are {after!r}, expected {want!r}"

    sa.tag_resource(resourceArn=arn, tags={"owner-team": "blue", "phase": "shipped"})
    want = {"sim2real": CHECK, "phase": "shipped", "owner-team": "blue"}
    again = _tags_once_equal(sa, arn, want, budget)
    assert again == want, (
        f"re-sending an identical tag beside a changed one gave {again!r}, expected {want!r}"
    )

    read = sa.batch_get_agent_spaces(agentSpaceIds=[space_id])
    spaces = read["agentSpaces"]
    assert [s["agentSpaceId"] for s in spaces] == [space_id], (
        f"BatchGetAgentSpaces returned ids {[s['agentSpaceId'] for s in spaces]!r}"
    )
    assert (spaces[0]["name"], spaces[0].get("description")) == (name, description), (
        f"tagging changed the space to name={spaces[0]['name']!r} "
        f"description={spaces[0].get('description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
