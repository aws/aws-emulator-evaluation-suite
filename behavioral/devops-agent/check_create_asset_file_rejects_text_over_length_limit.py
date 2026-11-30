"""create-asset-file-rejects-text-over-length-limit."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-asset-file-rejects-text-over-length-limit"
GROUP = "asset-files"
SERVICES = ["devops-agent"]

# AssetFileText is modelled with a maximum length of 6291456 characters.
_TEXT_MAX = 6291456
# The accepted control: a text body above 1.5 MiB. A request carrying text near the modelled maximum
# (5 MiB and up) is answered with a server error, so the control cannot sit at the limit itself.
_LARGE_ACCEPTED = 1572865


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _file_paths(client, space_id: str, asset_id: str) -> set[str]:
    paths: set[str] = set()
    kwargs = {"agentSpaceId": space_id, "assetId": asset_id}
    while True:
        page = client.list_asset_files(**kwargs)
        paths.update(item["path"] for item in page["items"])
        if not page.get("nextToken"):
            return paths
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateAssetFile stores and returns a 1572865-character text file, and refuses 6291457 characters
    with a ValidationException naming the 6291456 limit; nothing is stored and the version holds.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/APIReference/API_CreateAssetFile.html
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-devops-agent-len-"), tags={"sim2real": "probe"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"name": "length-bound", "description": "holds a reference file beside its entry point",
                  "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# length bound"}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))

    large = "references/large.md"
    large_text = "a" * _LARGE_ACCEPTED
    added = client.create_asset_file(agentSpaceId=space_id, assetId=asset_id,
                                     path=large, content={"text": large_text})
    assert added["file"]["version"] == 2, f"a second file should make version 2, got {added['file']['version']!r}"
    stored = client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=large)["file"]["content"]
    assert stored.get("text") == large_text, (
        f"GetAssetFile of the large file: {len(stored.get('text') or '')} characters, expected {_LARGE_ACCEPTED}"
    )

    oversize = "references/oversize.md"
    got = _refusal(lambda: client.create_asset_file(
        agentSpaceId=space_id, assetId=asset_id, path=oversize, content={"text": "b" * (_TEXT_MAX + 1)}))
    expected = ("ValidationException",
                f"1 validation error detected. Value with length {_TEXT_MAX + 1} at '/content/text' "
                f"failed to satisfy constraint: Member must have length less than or equal to {_TEXT_MAX}")
    assert got == expected, f"over-limit text: expected {expected!r}, got {got!r}"

    paths = _file_paths(client, space_id, asset_id)
    assert paths == {"SKILL.md", large}, f"ListAssetFiles after the refusal: {sorted(paths)!r}"

    got = _refusal(lambda: client.get_asset_file(agentSpaceId=space_id, assetId=asset_id, path=oversize))
    assert got == ("ResourceNotFoundException", f"Resource not found: {oversize}"), (
        f"reading the refused path: {got!r}"
    )

    version = client.get_asset(agentSpaceId=space_id, assetId=asset_id)["asset"]["version"]
    assert version == 2, f"the refused file must not advance the asset version; GetAsset reports {version!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
