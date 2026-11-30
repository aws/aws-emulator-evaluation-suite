"""asset-version-history-follows-content-edits-and-empties-on-delete."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-version-history-follows-content-edits-and-empties-on-delete"
GROUP = "asset-versions"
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


def _assert_asset_gone(got, what):
    """``got`` is the not-found refusal whose message, its asset id shaped, reads exactly as expected."""
    code, message = got
    shaped = (code, ASSET_ID.sub("<asset-id>", message))
    assert shaped == ("ResourceNotFoundException", "Asset not found: <asset-id>"), f"{what} gave {shaped!r}"


def _history(client, space_id, asset_id):
    """Every version number ListAssetVersions reports, across pages, smallest first."""
    found = []
    token = None
    while True:
        kwargs = {"agentSpaceId": space_id, "assetId": asset_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = client.list_asset_versions(**kwargs)
        assert len(page["items"]) <= 1, f"maxResults=1 returned {len(page['items'])} versions"
        found.extend(item["version"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return sorted(found)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each content edit of an asset (a file update, a whole-content replace) adds one version that
    ListAssetVersions pages through; once the asset is deleted its file can no longer be updated and
    its history lists empty.
    """
    agent = ctx.client("devops-agent")
    space_id = agent.create_agent_space(
        name=ctx.unique_name("sim2real-versions-space-"), tags={"sim2real": "asset-versions"},
    )["agentSpace"]["agentSpaceId"]
    assert SPACE_ID.fullmatch(space_id), f"CreateAgentSpace returned an agentSpaceId of length {len(space_id)} that is not a UUID"
    ctx.on_cleanup(_teardown(lambda s=space_id: agent.delete_agent_space(agentSpaceId=s), "ResourceNotFoundException"))

    created = agent.create_asset(
        agentSpaceId=space_id,
        assetType="skill",
        metadata={"name": "versioned-skill", "description": "Edited twice to build a history.",
                  "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "draft one"}}},
    )["asset"]
    asset_id = created["assetId"]
    assert ASSET_ID.fullmatch(asset_id), "CreateAsset returned an assetId not shaped ki-<uuid>"
    ctx.on_cleanup(_teardown(lambda s=space_id, a=asset_id: agent.delete_asset(agentSpaceId=s, assetId=a),
                             "ResourceNotFoundException"))
    assert created["version"] == 1, f"a new asset started at version {created['version']!r}"
    assert _history(agent, space_id, asset_id) == [1], f"fresh history: {_history(agent, space_id, asset_id)!r}"

    edited = agent.update_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path="SKILL.md", content={"text": "draft two"},
    )["file"]
    assert edited["version"] == 2, f"the file update produced version {edited['version']!r}"

    replaced = agent.update_asset(
        agentSpaceId=space_id, assetId=asset_id,
        content={"file": {"path": "SKILL.md", "body": {"text": "draft three"}}},
    )["asset"]
    assert replaced["version"] == 3, f"the content replace produced version {replaced['version']!r}"

    history = _history(agent, space_id, asset_id)
    assert history == [1, 2, 3], f"history after two edits was {history!r}, expected [1, 2, 3]"
    current = agent.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]
    assert current["version"] == max(history), (
        f"GetAsset reports version {current['version']!r}, history tops out at {max(history)!r}"
    )
    body = agent.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path="SKILL.md")["file"]["content"]
    assert body.get("text") == "draft three", f"the latest file text is {body!r}"

    agent.delete_asset(agentSpaceId=space_id, assetId=asset_id)
    got = _refusal(lambda: agent.get_asset(agentSpaceId=space_id, assetId=asset_id))
    _assert_asset_gone(got, "GetAsset after delete")
    got = _refusal(lambda: agent.update_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path="SKILL.md", content={"text": "draft four"},
    ))
    _assert_asset_gone(got, "UpdateAssetFile on the deleted asset")
    after = agent.list_asset_versions(agentSpaceId=space_id, assetId=asset_id)
    assert after["items"] == [], f"a deleted asset still lists versions {after['items']!r}"
    assert not after.get("nextToken"), f"an empty history carried a nextToken {after.get('nextToken')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
