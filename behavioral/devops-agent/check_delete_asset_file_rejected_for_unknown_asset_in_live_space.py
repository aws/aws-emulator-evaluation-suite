"""delete-asset-file-rejected-for-unknown-asset-in-live-space."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-asset-file-rejected-for-unknown-asset-in-live-space"
GROUP = "asset-files"
SERVICES = ["devops-agent"]
# An asset id no new agent space holds.
UNKNOWN_ASSET = "sim2real-no-such-asset"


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


def _paths(dvo, space_id, asset_id):
    """Every file path of the asset, across pages."""
    found, token = [], None
    while True:
        page = dvo.list_asset_files(agentSpaceId=space_id, assetId=asset_id, **({"nextToken": token} if token else {}))
        found += [item["path"] for item in page["items"]]
        token = page.get("nextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteAssetFile naming an asset id the live space does not hold is refused with
    ResourceNotFoundException, while the same path deleted from a real skill asset goes away.
    """
    dvo = ctx.client("devops-agent")
    space_id = dvo.create_agent_space(
        name=ctx.unique_name("sim2real-behav-dvo-files-"), tags={"sim2real": "delete-asset-file"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    skill_id = dvo.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"name": "disk-pressure", "description": "triage for full volumes", "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# Disk pressure\nCheck free space first."}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_asset(agentSpaceId=space_id, assetId=skill_id),
                             "ResourceNotFoundException"))
    dvo.create_asset_file(agentSpaceId=space_id, assetId=skill_id, path="runbook.md",
                          content={"text": "1. df -h\n2. rotate logs"})
    assert _paths(dvo, space_id, skill_id) == ["SKILL.md", "runbook.md"], "the skill should hold two files"

    refused = _refusal(lambda: dvo.delete_asset_file(agentSpaceId=space_id, assetId=UNKNOWN_ASSET, path="runbook.md"))
    assert refused == ("ResourceNotFoundException", "Asset not found: " + UNKNOWN_ASSET, 404), (
        f"delete from an unknown asset: {refused!r}"
    )
    kept = _paths(dvo, space_id, skill_id)
    assert kept == ["SKILL.md", "runbook.md"], f"the refused delete must not touch the real skill: {kept!r}"

    dvo.delete_asset_file(agentSpaceId=space_id, assetId=skill_id, path="runbook.md")
    remaining = _paths(dvo, space_id, skill_id)
    assert remaining == ["SKILL.md"], f"deleting runbook.md from the real skill should leave SKILL.md: {remaining!r}"
    gone = _refusal(lambda: dvo.get_asset_file(agentSpaceId=space_id, assetId=skill_id, path="runbook.md"))
    assert gone == ("ResourceNotFoundException", "Resource not found: runbook.md", 404), (
        f"the deleted file should be unreadable: {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
