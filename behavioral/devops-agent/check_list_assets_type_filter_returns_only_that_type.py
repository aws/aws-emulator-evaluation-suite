"""list-assets-type-filter-returns-only-that-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-type-filter-returns-only-that-type"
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


def _listed(client, space_id: str, **filters) -> list[dict]:
    """Every asset ListAssets returns for the space and ``filters``, across all pages."""
    items: list[dict] = []
    kwargs = {"agentSpaceId": space_id, "maxResults": 50, **filters}
    for _ in range(20):
        resp = client.list_assets(**kwargs)
        items.extend(resp["items"])
        if not resp.get("nextToken"):
            return items
        kwargs["nextToken"] = resp["nextToken"]
    raise AssertionError("ListAssets kept returning a nextToken after 20 pages")


def _until_listed(client, space_id: str, asset_id: str, budget_s: float = 60.0, **filters) -> list[dict]:
    deadline = time.monotonic() + budget_s
    while True:
        items = _listed(client, space_id, **filters)
        if any(i["assetId"] == asset_id for i in items):
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"the created asset never appeared in ListAssets with {filters!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssets with an assetType returns only assets of that type: an artifact and a skill the
    space holds are each listed under their own type, the artifact with its title and version, and
    neither under the other type.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-asset-type-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    title = "filtered inventory record"
    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": title, "description": "listed under its own type only"},
        content={"file": {"path": "inventory.json", "body": {"text": json.dumps({"hosts": 3})}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))

    unfiltered = _until_listed(client, space_id, asset_id)
    types_present = {i["assetType"] for i in unfiltered}

    artifacts = _until_listed(client, space_id, asset_id, assetType="artifact")
    stray = sorted({i["assetType"] for i in artifacts} - {"artifact"})
    assert not stray, f"assetType=artifact also listed assets of type {stray!r}"
    mine = [i for i in artifacts if i["assetId"] == asset_id]
    assert len(mine) == 1, f"the artifact was listed {len(mine)} times under its type"
    assert mine[0]["metadata"].get("title") == title, f"listed metadata was {mine[0]['metadata']!r}"
    assert mine[0]["version"] == 1, f"a never-updated artifact listed version {mine[0]['version']!r}"
    unfiltered_artifacts = sorted(i["assetId"] for i in unfiltered if i["assetType"] == "artifact")
    assert sorted(i["assetId"] for i in artifacts) == unfiltered_artifacts, (
        f"the artifact filter listed {len(artifacts)} assets; the unfiltered listing holds "
        f"{len(unfiltered_artifacts)} artifacts"
    )

    skill_name = ctx.unique_name("sim2real-filter-skill-")
    skill_id = client.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"name": skill_name, "description": "listed under skill only", "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# Filtered skill\n\nListed under its own type.\n"}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=skill_id),
                             "ResourceNotFoundException"))

    skills = _until_listed(client, space_id, skill_id, assetType="skill")
    assert all(i["assetType"] == "skill" for i in skills), (
        f"assetType=skill listed types {sorted({i['assetType'] for i in skills})!r}"
    )
    assert [i["assetId"] for i in skills].count(skill_id) == 1, "the skill was not listed once under its type"
    assert asset_id not in {i["assetId"] for i in skills}, "the artifact was listed under assetType=skill"
    artifacts_after = _listed(client, space_id, assetType="artifact")
    assert skill_id not in {i["assetId"] for i in artifacts_after}, "the skill was listed under assetType=artifact"
    assert asset_id in {i["assetId"] for i in artifacts_after}, "the artifact left its type's listing"
    assert "artifact" in types_present, f"the unfiltered listing held only types {sorted(types_present)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
