"""create-asset-file-on-occupied-skill-path-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-asset-file-on-occupied-skill-path-rejected"
GROUP = "asset-files"
SERVICES = ["devops-agent"]

SPACE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ASSET_ID = re.compile(r"ki-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _version_numbers(client, space_id, asset_id):
    numbers = []
    token = None
    while True:
        kwargs = {"agentSpaceId": space_id, "assetId": asset_id}
        if token:
            kwargs["nextToken"] = token
        page = client.list_asset_versions(**kwargs)
        numbers.extend(item["version"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return sorted(numbers)


def _paths(client, space_id, asset_id):
    return sorted(f["path"] for f in client.list_asset_files(agentSpaceId=space_id, assetId=asset_id)["items"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A skill takes extra files at new paths, but CreateAssetFile on a path the skill already holds
    is refused, naming that path, and leaves the file's text and the version history untouched.
    """
    agent = ctx.client("devops-agent")
    space_id = agent.create_agent_space(
        name=ctx.unique_name("sim2real-dupfile-space-"), tags={"sim2real": "dup-file"},
    )["agentSpace"]["agentSpaceId"]
    assert SPACE_ID.fullmatch(space_id), "CreateAgentSpace returned an agentSpaceId that is not a lowercase UUID"
    ctx.on_cleanup(_teardown(lambda s=space_id: agent.delete_agent_space(agentSpaceId=s), "ResourceNotFoundException"))

    asset_id = agent.create_asset(
        agentSpaceId=space_id,
        assetType="skill",
        metadata={"name": "dup-path-skill", "description": "Holds a main file and one reference.",
                  "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# main instructions"}}},
    )["asset"]["assetId"]
    assert ASSET_ID.fullmatch(asset_id), "CreateAsset returned an assetId not shaped ki-<uuid>"
    ctx.on_cleanup(_teardown(lambda s=space_id, a=asset_id: agent.delete_asset(agentSpaceId=s, assetId=a),
                             "ResourceNotFoundException"))

    added = agent.create_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path="references/notes.md", content={"text": "first notes"},
    )["file"]
    assert added["path"] == "references/notes.md", f"the new file came back at {added['path']!r}"
    assert _paths(agent, space_id, asset_id) == ["SKILL.md", "references/notes.md"], (
        f"files after adding a reference: {_paths(agent, space_id, asset_id)!r}"
    )
    before = _version_numbers(agent, space_id, asset_id)
    assert before == [1, 2], f"versions after one added file were {before!r}, expected [1, 2]"

    got = _refusal(lambda: agent.create_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path="references/notes.md", content={"text": "overwrite attempt"},
    ))
    assert got == (
        "ValidationException",
        "File 'references/notes.md' already exists. Use UpdateAssetFile to replace its contents.",
    ), f"re-creating a reference path gave {got!r}"

    got = _refusal(lambda: agent.create_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path="SKILL.md", content={"text": "replacement main"},
    ))
    assert got == (
        "ValidationException",
        "File 'SKILL.md' already exists on this skill. Use UpdateAssetFile to replace its contents.",
    ), f"re-creating the main skill file gave {got!r}"

    notes = agent.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path="references/notes.md")["file"]
    assert notes["content"].get("text") == "first notes", f"reference text after the refusals: {notes['content']!r}"
    main = agent.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path="SKILL.md")["file"]
    assert main["content"].get("text") == "# main instructions", f"main text after the refusals: {main['content']!r}"
    after = _version_numbers(agent, space_id, asset_id)
    assert after == before, f"refused creates changed the version history from {before!r} to {after!r}"

    agent.update_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path="references/notes.md", content={"text": "second notes"},
    )
    notes = agent.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path="references/notes.md")["file"]
    assert notes["content"].get("text") == "second notes", (
        f"UpdateAssetFile on the occupied path left {notes['content']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
