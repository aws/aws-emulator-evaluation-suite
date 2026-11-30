"""create-asset-reused-client-token-with-changed-request-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-asset-reused-client-token-with-changed-request-rejected"
GROUP = "asset-idempotency"
SERVICES = ["devops-agent"]

TOKEN_CONFLICT = "A different request was already submitted with this clientToken."


def _refusal(call):
    """Code and message of the ClientError that call() raises; succeeding is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _artifact_ids(client, space_id):
    """Every artifact id in the space, across all pages."""
    ids, token = set(), None
    while True:
        kwargs = {"agentSpaceId": space_id, "assetType": "artifact", "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = client.list_assets(**kwargs)
        ids.update(item["assetId"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids


def _artifact_ids_holding(client, space_id, wanted, budget_s=60.0):
    """The space's artifact ids once they include ``wanted``; listings may trail the write."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _artifact_ids(client, space_id)
        if wanted in ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"artifact never appeared in ListAssets within {budget_s}s; {len(ids)} listed")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A CreateAsset retry with the same clientToken returns the asset it first made; the token
    sent with a changed file is refused with ConflictException and stores nothing, while a fresh
    token accepts that same changed request as a new asset.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    token = str(uuid.uuid4())
    metadata = {"title": "idempotent artifact", "description": "created once per token"}

    def create(path, text, client_token):
        return client.create_asset(
            agentSpaceId=space_id, assetType="artifact", metadata=metadata,
            content={"file": {"path": path, "body": {"text": text}}}, clientToken=client_token,
        )["asset"]

    first = create("entry.json", '{"draft": 1}', token)
    first_id = first["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=first_id),
                             "ResourceNotFoundException"))
    held = _artifact_ids_holding(client, space_id, first_id)

    retry = create("entry.json", '{"draft": 1}', token)
    assert retry["assetId"] == first_id, "the identical retry minted a different asset id"
    assert retry["version"] == first["version"] == 1, (
        f"the retry changed the version: first {first['version']!r}, retry {retry['version']!r}"
    )

    got = _refusal(lambda: create("entry.json", '{"draft": 2}', token))
    assert got == ("ConflictException", TOKEN_CONFLICT), f"changed file text with the same token: {got!r}"
    got = _refusal(lambda: create("other.json", '{"draft": 1}', token))
    assert got == ("ConflictException", TOKEN_CONFLICT), f"changed file path with the same token: {got!r}"

    after = _artifact_ids(client, space_id)
    assert after == held, f"the refused requests changed the artifact set: {len(held)} before, {len(after)} after"
    files = [f["path"] for f in client.list_asset_files(agentSpaceId=space_id, assetId=first_id)["items"]]
    assert files == ["entry.json"], f"the first artifact's files changed: {files!r}"
    kept = client.get_asset_file(agentSpaceId=space_id, assetId=first_id, path="entry.json")
    assert kept["file"]["content"]["text"] == '{"draft": 1}', (
        f"the first artifact's content changed: {kept['file']['content']!r}"
    )

    second = create("entry.json", '{"draft": 2}', str(uuid.uuid4()))
    second_id = second["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=second_id),
                             "ResourceNotFoundException"))
    assert second_id != first_id, "a fresh token returned the first artifact instead of a new one"
    stored = client.get_asset_file(agentSpaceId=space_id, assetId=second_id, path="entry.json")
    assert stored["file"]["content"]["text"] == '{"draft": 2}', (
        f"the fresh-token artifact holds the wrong content: {stored['file']['content']!r}"
    )
    final = _artifact_ids_holding(client, space_id, second_id)
    assert final == held | {second_id}, (
        f"expected exactly one more artifact after the fresh token: {len(held)} before, {len(final)} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
