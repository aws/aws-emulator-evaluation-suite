"""list-asset-files-rejects-asset-version-never-written."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-files-rejects-asset-version-never-written"
GROUP = "asset-files"
SERVICES = ["devops-agent"]


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup callable: run ``undo`` and raise unless AWS says the thing is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check, quoting it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssetFiles refuses an assetVersion one past the asset's latest, and lists that version's
    files once an edit has written it.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-dva-nover-"), tags={"sim2real": "list-asset-files-version"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_agent_space(agentSpaceId=space),
                                     "ResourceNotFoundException"))

    asset = agent.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": "capacity table", "description": "one json file"},
        content={"file": {"path": "capacity.json", "body": {"text": '{"rps": 100}'}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_asset(agentSpaceId=space, assetId=asset),
                                     "ResourceNotFoundException"))

    current = agent.list_asset_files(agentSpaceId=space, assetId=asset, assetVersion=1)["items"]
    assert [f["path"] for f in current] == ["capacity.json"], f"version 1 lists {current!r}"

    code, message = _refusal(lambda: agent.list_asset_files(
        agentSpaceId=space, assetId=asset, assetVersion=2))
    assert (code, message) == ("ResourceNotFoundException", "Asset does not exist"), (
        f"listing version 2 before it exists was answered {code}: {message!r}"
    )

    agent.update_asset_file(agentSpaceId=space, assetId=asset, path="capacity.json",
                            content={"text": '{"rps": 200}'})
    deadline = time.monotonic() + 60
    while True:
        try:
            written = agent.list_asset_files(agentSpaceId=space, assetId=asset, assetVersion=2)["items"]
            break
        except ClientError as exc:
            # A just-written version may take a moment to become listable.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(1)
    assert [(f["path"], f["version"]) for f in written] == [("capacity.json", 2)], (
        f"version 2, once written, lists {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
