"""list-tags-for-resource-on-deleted-agent-space-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-on-deleted-agent-space-rejected"
GROUP = "error-semantics"
SERVICES = ["securityagent"]

_SPACE_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _drop_space(sa, space_id: str) -> None:
    """Delete one agent space; an id already gone is the only answer taken as success."""
    try:
        sa.delete_agent_space(agentSpaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _gone(sa, space_id: str, budget_s: float) -> None:
    """Poll BatchGetAgentSpaces until it reports ``space_id`` as not found."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sa.batch_get_agent_spaces(agentSpaceIds=[space_id])
        if space_id in got.get("notFound", []):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"agent space still readable after delete: {got!r}")
        time.sleep(2)


def _listed_as(sa, arn: str, want: dict, budget_s: float) -> dict:
    """Read the tag map until it equals ``want`` or ``budget_s`` passes; return the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = sa.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListTagsForResource returns exactly the tags an agent space was created with and TagResource
    adds to them, and once the space is deleted both requests on its ARN are refused as not found.

    Reference: https://docs.aws.amazon.com/securityagent/latest/APIReference/API_ListTagsForResource.html
    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_securityagent.html
    """
    sa = ctx.client("securityagent")
    name = ctx.unique_name("sim2real-lt-")
    created_tags = {"sim2real": CHECK, "stage": "review"}

    made = sa.create_agent_space(name=name, description="sim2real tag listing", tags=created_tags)
    space_id = made["agentSpaceId"]
    ctx.on_cleanup(lambda sid=space_id: _drop_space(sa, sid))
    assert _SPACE_ID.match(space_id), f"agentSpaceId has an unexpected shape: {space_id!r}"
    assert made["name"] == name, f"CreateAgentSpace echoed name {made['name']!r}, sent {name!r}"

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    arn = f"arn:{partition}:securityagent:{ctx.region}:{ctx.account}:agent-space/{space_id}"

    listed = sa.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == created_tags, (
        f"ListTagsForResource on a live agent space returned {listed!r}, expected {created_tags!r}"
    )

    sa.tag_resource(resourceArn=arn, tags={"phase": "live"})
    live_tags = {**created_tags, "phase": "live"}
    seen = _listed_as(sa, arn, live_tags, max(20.0, min(60.0, ctx.time_left() / 4)))
    assert seen == live_tags, (
        f"after TagResource on the live agent space the tags are {seen!r}, expected {live_tags!r}"
    )

    sa.delete_agent_space(agentSpaceId=space_id)
    _gone(sa, space_id, max(30.0, min(120.0, ctx.time_left() - 60)))

    got = _refusal(lambda: sa.list_tags_for_resource(resourceArn=arn))
    assert got == ("NotFoundException", "Resource was not found"), (
        f"ListTagsForResource on a deleted agent space gave {got!r}"
    )

    tagged = _refusal(lambda: sa.tag_resource(resourceArn=arn, tags={"stage": "late"}))
    assert tagged == ("NotFoundException", "Resource was not found"), (
        f"TagResource on a deleted agent space gave {tagged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
