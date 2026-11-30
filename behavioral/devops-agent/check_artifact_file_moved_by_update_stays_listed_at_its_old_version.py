"""artifact-file-moved-by-update-stays-listed-at-its-old-version."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "artifact-file-moved-by-update-stays-listed-at-its-old-version"
GROUP = "asset-lifecycle"
SERVICES = ["devops-agent"]

OLD_PATH = "original.json"
NEW_PATH = "renamed.json"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(client, space_id, asset_id, **version):
    pages = client.get_paginator("list_asset_files").paginate(agentSpaceId=space_id, assetId=asset_id, **version)
    return sorted(item["path"] for page in pages for item in page["items"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Writing an artifact's file under a new path replaces its one file in a new version, while
    listing and reading the earlier version still serve the original path and content.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-move-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    original = {"text": json.dumps({"place": "original"})}
    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": "moving file", "description": "path replacement"},
        content={"file": {"path": OLD_PATH, "body": original}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))
    assert _listed(client, space_id, asset_id) == [OLD_PATH], (
        f"a new artifact should list its one file: {_listed(client, space_id, asset_id)!r}"
    )

    moved = {"text": json.dumps({"place": "renamed"})}
    written = client.update_asset_file(agentSpaceId=space_id, assetId=asset_id, path=NEW_PATH, content=moved)["file"]
    assert (written["path"], written["version"]) == (NEW_PATH, 2), f"expected {NEW_PATH!r} at version 2, got {written!r}"

    latest = _listed(client, space_id, asset_id)
    assert latest == [NEW_PATH], f"the latest version should hold only the new path, listed {latest!r}"
    earlier = _listed(client, space_id, asset_id, assetVersion=1)
    assert earlier == [OLD_PATH], f"version 1 should still list the original path, listed {earlier!r}"

    old_read = client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=OLD_PATH, assetVersion=1)["file"]
    assert old_read["content"] == original, f"version 1 content changed: {old_read['content']!r}"
    new_read = client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=NEW_PATH)["file"]
    assert new_read["content"] == moved, f"the new path should serve the written content: {new_read['content']!r}"
    head = client.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]
    assert head["version"] == 2, f"GetAsset should report version 2, got {head['version']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
