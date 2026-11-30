"""update-asset-reused-client-token-with-changed-metadata-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-reused-client-token-with-changed-metadata-rejected"
GROUP = "asset-idempotency"
SERVICES = ["devops-agent"]

_CONFLICT = "A different request was already submitted with this clientToken."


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateAsset replays a reused clientToken with the same body, but refuses it with
    ConflictException when the body changes, leaving the asset at the replayed version.
    """
    dvo = ctx.client("devops-agent")
    space_id = dvo.create_agent_space(
        name=ctx.unique_name("sim2real-behav-dvo-idem-"), tags={"sim2real": "update-asset-token"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    asset = dvo.create_asset(
        agentSpaceId=space_id, assetType="artifact",
        metadata={"title": "ledger v1", "description": "idempotent update subject"},
        content={"file": {"path": "ledger.json", "body": {"text": "{\"rows\": 1}"}}},
    )["asset"]
    asset_id = asset["assetId"]
    ctx.on_cleanup(_teardown(lambda: dvo.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))
    assert asset["version"] == 1, f"a new asset should start at version 1, got {asset!r}"

    token = str(uuid.uuid4())
    first = dvo.update_asset(agentSpaceId=space_id, assetId=asset_id, clientToken=token,
                             metadata={"title": "ledger v2", "description": "idempotent update subject"})["asset"]
    assert (first["version"], first["metadata"]["title"]) == (2, "ledger v2"), f"first update: {first!r}"

    replay = dvo.update_asset(agentSpaceId=space_id, assetId=asset_id, clientToken=token,
                              metadata={"title": "ledger v2", "description": "idempotent update subject"})["asset"]
    assert (replay["version"], replay["metadata"]["title"]) == (2, "ledger v2"), (
        f"an identical retry with the same clientToken must not apply a second update: {replay!r}"
    )

    refused = _refusal(lambda: dvo.update_asset(
        agentSpaceId=space_id, assetId=asset_id, clientToken=token,
        metadata={"title": "ledger v3", "description": "idempotent update subject"},
    ))
    assert refused == ("ConflictException", _CONFLICT, 409), f"changed body under a used token: {refused!r}"

    stored = dvo.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]
    assert (stored["version"], stored["metadata"]["title"]) == (2, "ledger v2"), (
        f"the refused update must leave the asset unchanged: {stored!r}"
    )

    fresh = dvo.update_asset(agentSpaceId=space_id, assetId=asset_id, clientToken=str(uuid.uuid4()),
                             metadata={"title": "ledger v3", "description": "idempotent update subject"})["asset"]
    assert fresh["version"] == 3, f"the same change under a new token should apply: {fresh!r}"
    after = dvo.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]
    assert (after["version"], after["metadata"]["title"]) == (3, "ledger v3"), f"after the fresh update: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
