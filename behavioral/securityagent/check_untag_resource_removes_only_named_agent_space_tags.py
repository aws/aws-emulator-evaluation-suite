"""untag-resource-removes-only-named-agent-space-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-removes-only-named-agent-space-tags"
GROUP = "state"
SERVICES = ["securityagent"]

_SPACE_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _purge(sa, space_id: str) -> None:
    """Delete the agent space unless it is already gone."""
    try:
        sa.delete_agent_space(agentSpaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settled_tags(sa, arn: str, want: dict, budget_s: float) -> dict:
    """List the tags until they match ``want`` or ``budget_s`` passes, returning the last map."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = sa.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource removes exactly the keys it names from an agent space and leaves the rest;
    naming a key the space never carried is accepted and removes nothing else.

    Reference: https://docs.aws.amazon.com/securityagent/latest/APIReference/API_UntagResource.html
    """
    sa = ctx.client("securityagent")
    start = {"sim2real": CHECK, "cost-center": "4410", "tier": "gold", "region-scope": "local"}
    out = sa.create_agent_space(name=ctx.unique_name("sim2real-ut-"), tags=start)
    space_id = out["agentSpaceId"]
    ctx.on_cleanup(lambda sid=space_id: _purge(sa, sid))
    assert _SPACE_ID.match(space_id), f"agentSpaceId has an unexpected shape: {space_id!r}"

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    arn = f"arn:{partition}:securityagent:{ctx.region}:{ctx.account}:agent-space/{space_id}"
    budget = max(20.0, min(60.0, ctx.time_left() / 4))

    seen = _settled_tags(sa, arn, start, budget)
    assert seen == start, f"creation tags listed as {seen!r}, expected {start!r}"

    sa.untag_resource(resourceArn=arn, tagKeys=["cost-center", "tier"])
    want = {"sim2real": CHECK, "region-scope": "local"}
    seen = _settled_tags(sa, arn, want, budget)
    assert seen == want, f"after removing two keys the tags are {seen!r}, expected {want!r}"

    sa.untag_resource(resourceArn=arn, tagKeys=["never-set"])
    sa.tag_resource(resourceArn=arn, tags={"marker": "after-absent-key"})
    want = {"sim2real": CHECK, "region-scope": "local", "marker": "after-absent-key"}
    seen = _settled_tags(sa, arn, want, budget)
    assert seen == want, (
        f"removing a key the space never had, then adding one, left the tags as {seen!r}, "
        f"expected {want!r}"
    )

    sa.untag_resource(resourceArn=arn, tagKeys=["region-scope", "marker"])
    want = {"sim2real": CHECK}
    seen = _settled_tags(sa, arn, want, budget)
    assert seen == want, f"after removing the remaining extra keys the tags are {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
