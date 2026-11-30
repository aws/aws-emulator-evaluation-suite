"""update-asset-file-reused-client-token-with-new-content-rejected."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-file-reused-client-token-with-new-content-rejected"
GROUP = "asset-lifecycle"
SERVICES = ["devops-agent"]

FILE_PATH = "notes.json"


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
    """(code, message) of the ClientError fn() raises; raises if fn() succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _versions(client, space_id, asset_id):
    pages = client.get_paginator("list_asset_versions").paginate(agentSpaceId=space_id, assetId=asset_id)
    return sorted(v["version"] for page in pages for v in page["items"])


def _body(doc):
    return {"text": json.dumps(doc, sort_keys=True)}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A clientToken replayed with the same content returns the stored update without a new version,
    while the same token with different content is refused as a conflict and stores nothing.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-idem-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": "idempotent edits", "description": "token reuse"},
        content={"file": {"path": FILE_PATH, "body": _body({"rev": "first"})}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))

    token = str(uuid.uuid4())
    second = _body({"rev": "second"})
    first_try = client.update_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH,
                                         content=second, clientToken=token)["file"]
    assert first_try["version"] == 2, f"the first update should create version 2, got {first_try!r}"

    replay = client.update_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH,
                                      content=second, clientToken=token)["file"]
    assert (replay["version"], replay["content"]) == (2, second), (
        f"an identical replay should return the stored version 2 update, got {replay!r}"
    )
    assert _versions(client, space_id, asset_id) == [1, 2], (
        f"an identical replay must not add a version: {_versions(client, space_id, asset_id)!r}"
    )

    third = _body({"rev": "third"})
    got = _refusal(lambda: client.update_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH,
                                                    content=third, clientToken=token))
    assert got == ("ConflictException", "A different request was already submitted with this clientToken."), (
        f"reusing the token with new content should be a conflict, got {got!r}"
    )

    stored = client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH)["file"]
    assert stored["content"] == second, f"the refused update leaked into the file: {stored['content']!r}"
    assert _versions(client, space_id, asset_id) == [1, 2], (
        f"the refused update must not add a version: {_versions(client, space_id, asset_id)!r}"
    )

    fresh = client.update_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH,
                                     content=third, clientToken=str(uuid.uuid4()))["file"]
    assert fresh["version"] == 3, f"the same content under a fresh token should create version 3, got {fresh!r}"
    latest = client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH)["file"]
    assert latest["content"] == third, f"latest content should be the third revision, got {latest['content']!r}"
    older = client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=FILE_PATH, assetVersion=2)["file"]
    assert older["content"] == second, f"version 2 should still hold the second revision, got {older['content']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
