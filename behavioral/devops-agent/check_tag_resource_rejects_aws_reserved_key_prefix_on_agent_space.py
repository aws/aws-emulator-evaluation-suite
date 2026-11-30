"""tag-resource-rejects-aws-reserved-key-prefix-on-agent-space."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-rejects-aws-reserved-key-prefix-on-agent-space"
GROUP = "tagging"
SERVICES = ["devops-agent"]

SPACE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, but it should have been refused: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource refuses an agent-space tag key under the reserved aws: prefix in any letter case,
    applies none of that request, and still adds and removes ordinary keys exactly as named.
    """
    agent = ctx.client("devops-agent")
    space_id = agent.create_agent_space(
        name=ctx.unique_name("sim2real-tags-space-"), tags={"sim2real": "reserved-prefix"},
    )["agentSpace"]["agentSpaceId"]
    assert SPACE_ID.fullmatch(space_id), "CreateAgentSpace returned an agentSpaceId that is not a lowercase UUID"
    ctx.on_cleanup(_teardown(lambda s=space_id: agent.delete_agent_space(agentSpaceId=s), "ResourceNotFoundException"))
    arn = f"arn:aws:aidevops:{ctx.region}:{ctx.account}:agentspace/{space_id}"

    agent.tag_resource(resourceArn=arn, tags={"owner": "platform", "tier": "gold"})
    listed = agent.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == {"sim2real": "reserved-prefix", "owner": "platform", "tier": "gold"}, (
        f"tags after the ordinary TagResource: {listed!r}"
    )

    reserved = "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)"
    for key in ("aws:origin", "AWS:origin", "Aws:origin"):
        got = _refusal(lambda k=key: agent.tag_resource(resourceArn=arn, tags={k: "x", "region-note": "kept-out"}))
        assert got == ("BadRequestException", reserved), f"TagResource with key {key!r} gave {got!r}"

    unchanged = agent.list_tags_for_resource(resourceArn=arn)["tags"]
    assert unchanged == listed, f"a refused TagResource changed the tags from {listed!r} to {unchanged!r}"
    via_space = agent.get_agent_space(agentSpaceId=space_id)["tags"]
    assert via_space == listed, f"GetAgentSpace reports tags {via_space!r}, ListTagsForResource {listed!r}"

    agent.untag_resource(resourceArn=arn, tagKeys=["tier"])
    remaining = agent.list_tags_for_resource(resourceArn=arn)["tags"]
    assert remaining == {"sim2real": "reserved-prefix", "owner": "platform"}, (
        f"tags after untagging 'tier': {remaining!r}"
    )

    agent.delete_agent_space(agentSpaceId=space_id)
    got = _refusal(lambda: agent.list_tags_for_resource(resourceArn=arn))
    assert got == ("NotFoundException", "Resource was not found"), f"ListTagsForResource after the delete gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
