"""update-asset-content-replaces-artifact-file."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-content-replaces-artifact-file"
GROUP = "asset-content"
SERVICES = ["devops-agent"]


def _refusal(call):
    """(code, message, HTTP status) of the ClientError call() raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _file_paths(dvo, space_id, asset_id):
    """Sorted paths the asset currently holds, read to the last page."""
    out, extra = [], {}
    while True:
        page = dvo.list_asset_files(agentSpaceId=space_id, assetId=asset_id, **extra)
        out.extend(entry["path"] for entry in page["items"])
        if not page.get("nextToken"):
            return sorted(out)
        extra = {"nextToken": page["nextToken"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateAsset with new file content swaps an artifact's single file: the new path serves the
    new JSON, the old path is gone, and the asset keeps its id and its whole stored metadata (the
    title and ACTIVE status; a submitted description is not stored) at the next version.
    """
    dvo = ctx.client("devops-agent")
    space_id = dvo.create_agent_space(
        name=ctx.unique_name("sim2real-behav-dvo-swap-"), tags={"sim2real": "update-asset-content"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    old_doc = {"service": "checkout", "owner": "payments"}
    new_doc = {"service": "checkout", "owner": "storefront", "tier": 1}
    created = dvo.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": "service owners", "description": "who answers for each service"},
        content={"file": {"path": "owners.json", "body": {"text": json.dumps(old_doc)}}},
    )["asset"]
    asset_id = created["assetId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))
    assert _file_paths(dvo, space_id, asset_id) == ["owners.json"], "the new artifact should hold owners.json"
    before = dvo.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]["metadata"]
    assert before == {"title": "service owners", "status": "ACTIVE"}, (
        f"the stored artifact metadata should be its title and ACTIVE status: {before!r}"
    )

    updated = dvo.update_asset(
        agentSpaceId=space_id, assetId=asset_id,
        content={"file": {"path": "owners-v2.json", "body": {"text": json.dumps(new_doc)}}},
    )["asset"]
    assert (updated["assetId"], updated["version"]) == (asset_id, created["version"] + 1), (
        f"the update should keep the id and advance the version by one: {updated!r}"
    )

    paths = _file_paths(dvo, space_id, asset_id)
    assert paths == ["owners-v2.json"], f"the artifact should now hold only the new file: {paths!r}"
    served = dvo.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path="owners-v2.json")["file"]
    assert json.loads(served["content"]["text"]) == new_doc, f"new file content: {served['content']!r}"
    old = _refusal(lambda: dvo.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path="owners.json"))
    assert old == ("ResourceNotFoundException", "Resource not found: owners.json", 404), (
        f"the replaced path should be unreadable: {old!r}"
    )

    stored = dvo.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]
    assert (stored["version"], stored["metadata"]) == (updated["version"], before), (
        f"a content-only update should leave the whole stored metadata unchanged: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
