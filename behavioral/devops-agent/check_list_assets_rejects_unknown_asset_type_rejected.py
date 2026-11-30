"""list-assets-rejects-unknown-asset-type-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-rejects-unknown-asset-type-rejected"
GROUP = "asset-listing"
SERVICES = ["devops-agent"]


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


def _listed(client, space_id, **filters):
    """{assetId: assetType} over every page of ListAssets."""
    seen, token = {}, None
    while True:
        page = client.list_assets(agentSpaceId=space_id, **filters, **({"nextToken": token} if token else {}))
        seen.update({a["assetId"]: a["assetType"] for a in page["items"]})
        token = page.get("nextToken")
        if not token:
            return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssets filters by assetType, returning only assets of that type, and refuses a type
    outside the known set with ValidationException naming it rather than an empty page.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-list-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", space_id), (
        f"the agent space id ({len(space_id)} chars) does not match the AgentSpaceId pattern"
    )

    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": "listed artifact", "description": "type filter"},
        content={"file": {"path": "listed.json", "body": {"text": json.dumps({"kind": "artifact"})}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", asset_id), (
        f"the asset id ({len(asset_id)} chars) does not match the ResourceId pattern"
    )

    everything = _listed(client, space_id)
    assert everything.get(asset_id) == "artifact", f"unfiltered listing {everything!r} lacks the artifact"
    artifacts = _listed(client, space_id, assetType="artifact")
    assert artifacts == {k: v for k, v in everything.items() if v == "artifact"}, (
        f"assetType=artifact returned {artifacts!r} from {everything!r}"
    )
    seeded_skills = {k: v for k, v in everything.items() if v == "skill"}
    assert seeded_skills, f"the unfiltered listing {everything!r} holds no skill the new space was given"
    skills = _listed(client, space_id, assetType="skill")
    assert skills == seeded_skills, f"assetType=skill returned {skills!r} from {everything!r}"

    unknown = "playbook-notes"
    code, message = _refusal(lambda: client.list_assets(agentSpaceId=space_id, assetType=unknown))
    assert (code, message) == ("ValidationException", f"Unknown asset type: {unknown}"), (
        f"assetType={unknown!r} answered {code!r}: {message!r}"
    )

    again = _listed(client, space_id, assetType="artifact")
    assert again == artifacts, f"after the refusal assetType=artifact returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
