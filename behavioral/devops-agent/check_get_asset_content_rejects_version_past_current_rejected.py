"""get-asset-content-rejects-version-past-current-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-content-rejects-version-past-current-rejected"
GROUP = "asset-content"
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


def _wording(message):
    """The message's fixed wording, with the id it names after the last ': ' elided."""
    head, sep, _ = message.rpartition(": ")
    return f"{head}{sep}<asset>" if sep else message


def _bundle(client, space_id, asset_id, **version):
    """The (version, {entry name: text}) GetAssetContent exports for the asset."""
    resp = client.get_asset_content(agentSpaceId=space_id, assetId=asset_id, **version)
    archive = zipfile.ZipFile(io.BytesIO(resp["content"]["zipFile"]))
    return resp["version"], {n: archive.read(n).decode("utf-8") for n in archive.namelist()}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetAssetContent exports each stored version's own bytes, refuses a version past the current
    one with ResourceNotFoundException naming the asset, and refuses every version once deleted.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-bundle-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", space_id), (
        f"the agent space id ({len(space_id)} chars) does not match the AgentSpaceId pattern"
    )

    first = json.dumps({"revision": "first", "token": str(uuid.uuid4())})
    second = json.dumps({"revision": "second", "token": str(uuid.uuid4())})
    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": "bundle export", "description": "two revisions of one file"},
        content={"file": {"path": "notes.json", "body": {"text": first}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", asset_id), (
        f"the asset id ({len(asset_id)} chars) does not match the ResourceId pattern"
    )
    revised = client.update_asset_file(agentSpaceId=space_id, assetId=asset_id, path="notes.json",
                                       content={"text": second})
    assert revised["file"]["version"] == 2, f"the update did not produce version 2: {revised['file']!r}"

    got = _bundle(client, space_id, asset_id, assetVersion=1)
    assert got == (1, {"notes.json": first}), f"version 1 bundle is {got!r}, expected the first text"
    got = _bundle(client, space_id, asset_id, assetVersion=2)
    assert got == (2, {"notes.json": second}), f"version 2 bundle is {got!r}, expected the second text"
    got = _bundle(client, space_id, asset_id)
    assert got == (2, {"notes.json": second}), f"unversioned bundle is {got!r}, expected version 2"

    code, message = _refusal(lambda: client.get_asset_content(agentSpaceId=space_id, assetId=asset_id,
                                                              assetVersion=3))
    assert (code, _wording(message)) == ("ResourceNotFoundException", "Asset not found: <asset>") and (
        message.endswith(asset_id)
    ), (
        f"version 3 answered {code!r}: {message!r}"
    )
    got = _bundle(client, space_id, asset_id)
    assert got == (2, {"notes.json": second}), f"after the refusal the bundle is {got!r}"

    client.delete_asset(agentSpaceId=space_id, assetId=asset_id)
    deadline = time.monotonic() + 60
    while True:
        try:
            client.get_asset_content(agentSpaceId=space_id, assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted asset still exports its content after 60 s")
        time.sleep(2)
    code, message = _refusal(lambda: client.get_asset_content(agentSpaceId=space_id, assetId=asset_id,
                                                              assetVersion=1))
    assert (code, _wording(message)) == ("ResourceNotFoundException", "Asset not found: <asset>") and (
        message.endswith(asset_id)
    ), (
        f"version 1 of the deleted asset answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
