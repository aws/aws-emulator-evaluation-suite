"""update-asset-content-advances-export-version-and-freezes-the-prior-one."""
from __future__ import annotations

import io
import json
import re
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-content-advances-export-version-and-freezes-the-prior-one"
GROUP = "asset-versioning"
SERVICES = ["devops-agent"]

_FILE = "ledger.json"
_SPACE_ID = re.compile(r"[a-zA-Z0-9-]{1,64}")
_ASSET_ID = re.compile(r"[a-zA-Z0-9_.-]{1,128}")
_NOT_FOUND = "Asset not found: "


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
    """(code, message) of the ClientError ``fn`` raises; raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _assert_not_found(got, asset: str, doing: str) -> None:
    code, message = got
    assert code == "ResourceNotFoundException", f"{doing} answered {code!r}"
    assert message.startswith(_NOT_FOUND) and message.endswith(asset), f"{doing} said {message!r}"


def _unzip(blob: bytes) -> dict:
    """Member name -> decoded text of an exported zip bundle."""
    with zipfile.ZipFile(io.BytesIO(blob)) as bundle:
        return {name: bundle.read(name).decode("utf-8") for name in bundle.namelist()}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Replacing an artifact's content makes the versionless export serve the new bytes as version 2,
    while an export pinned to version 1 still serves the original bytes and version 3 does not exist.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-behav-dvagent-ver-"), tags={"sim2real": "behav"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: agent.delete_agent_space(agentSpaceId=space), "ResourceNotFoundException"))
    assert _SPACE_ID.fullmatch(space), f"CreateAgentSpace minted an agentSpaceId of length {len(space)} off its pattern"

    first_body = json.dumps({"entries": [ctx.unique_name("first-")]})
    created = agent.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": "ledger before", "description": "artifact whose content is replaced"},
        content={"file": {"path": _FILE, "body": {"text": first_body}}},
    )["asset"]
    asset = created["assetId"]
    ctx.on_cleanup(_teardown(lambda: agent.delete_asset(agentSpaceId=space, assetId=asset),
                             "ResourceNotFoundException"))
    assert _ASSET_ID.fullmatch(asset), f"CreateAsset minted an assetId of length {len(asset)} off its pattern"
    assert created["version"] == 1, f"a new asset reported version {created['version']!r}, expected 1"

    second_body = json.dumps({"entries": [ctx.unique_name("second-")]})
    updated = agent.update_asset(
        agentSpaceId=space, assetId=asset,
        metadata={"title": "ledger after", "description": "artifact whose content was replaced"},
        content={"file": {"path": _FILE, "body": {"text": second_body}}},
    )["asset"]
    assert updated["version"] == 2, f"UpdateAsset reported version {updated['version']!r}, expected 2"

    read = agent.get_asset(agentSpaceId=space, assetId=asset)["asset"]
    assert read["version"] == 2, f"GetAsset after the update reported version {read['version']!r}"
    assert read["metadata"].get("title") == "ledger after", f"GetAsset metadata is {read['metadata']!r}"

    latest = agent.get_asset_content(agentSpaceId=space, assetId=asset)
    assert latest["version"] == 2, f"the versionless export reported version {latest['version']!r}"
    latest_files = _unzip(latest["content"]["zipFile"])
    assert latest_files == {_FILE: second_body}, f"the versionless export holds {latest_files!r}"

    pinned = agent.get_asset_content(agentSpaceId=space, assetId=asset, assetVersion=1)
    assert pinned["version"] == 1, f"the export pinned to version 1 reported {pinned['version']!r}"
    pinned_files = _unzip(pinned["content"]["zipFile"])
    assert pinned_files == {_FILE: first_body}, f"the version 1 export holds {pinned_files!r}"

    _assert_not_found(_refusal(lambda: agent.get_asset_content(agentSpaceId=space, assetId=asset, assetVersion=3)),
                      asset, "exporting a version the asset never reached")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
