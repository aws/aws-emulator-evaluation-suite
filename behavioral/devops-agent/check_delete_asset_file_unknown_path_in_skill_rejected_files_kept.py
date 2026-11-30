"""delete-asset-file-unknown-path-in-skill-rejected-files-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-asset-file-unknown-path-in-skill-rejected-files-kept"
GROUP = "asset-files"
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


def _listed(dvo, space_id, skill_id):
    """Sorted file paths the skill holds, following nextToken to the last page."""
    paths, kwargs = [], {}
    while True:
        page = dvo.list_asset_files(agentSpaceId=space_id, assetId=skill_id, **kwargs)
        paths.extend(item["path"] for item in page["items"])
        if not page.get("nextToken"):
            return sorted(paths)
        kwargs = {"nextToken": page["nextToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """In a two-file skill, DeleteAssetFile for a path the skill does not hold is refused with
    ValidationException and changes neither its files nor its version; a real path still deletes.
    """
    dvo = ctx.client("devops-agent")
    space_id = dvo.create_agent_space(
        name=ctx.unique_name("sim2real-behav-dvo-path-"), tags={"sim2real": "delete-asset-file-path"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    skill_id = dvo.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"name": "latency-spike", "description": "first checks for p99 jumps", "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# Latency spike\nCompare p50 and p99."}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_asset(agentSpaceId=space_id, assetId=skill_id),
                             "ResourceNotFoundException"))
    dvo.create_asset_file(agentSpaceId=space_id, assetId=skill_id, path="thresholds.md",
                          content={"text": "p99 > 800 ms pages"})
    before = dvo.get_asset(agentSpaceId=space_id, assetId=skill_id)["asset"]["version"]

    refused = _refusal(lambda: dvo.delete_asset_file(agentSpaceId=space_id, assetId=skill_id, path="missing.md"))
    code, message, status = refused
    assert (code, status) == ("ValidationException", 400), f"delete of a path the skill does not hold: {refused!r}"
    assert message.startswith("Path 'missing.md' not found") and message.endswith(" for DELETE"), (
        f"delete of a path the skill does not hold: {message!r}"
    )
    files = _listed(dvo, space_id, skill_id)
    assert files == ["SKILL.md", "thresholds.md"], f"files after refusal: {files!r}"
    unchanged = dvo.get_asset(agentSpaceId=space_id, assetId=skill_id)["asset"]["version"]
    assert unchanged == before, f"a refused delete must not bump the version: {before!r} -> {unchanged!r}"
    body = dvo.get_asset_file(agentSpaceId=space_id, assetId=skill_id, path="thresholds.md")["file"]["content"]
    assert body == {"text": "p99 > 800 ms pages"}, f"thresholds.md content changed: {body!r}"

    dvo.delete_asset_file(agentSpaceId=space_id, assetId=skill_id, path="thresholds.md")
    files = _listed(dvo, space_id, skill_id)
    assert files == ["SKILL.md"], f"after deleting the real path: {files!r}"
    again = _refusal(lambda: dvo.delete_asset_file(agentSpaceId=space_id, assetId=skill_id, path="thresholds.md"))
    code, message, status = again
    assert (code, status) == ("ValidationException", 400), f"a second delete of the removed path: {again!r}"
    assert message.startswith("Path 'thresholds.md' not found") and message.endswith(" for DELETE"), (
        f"a second delete of the removed path: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
