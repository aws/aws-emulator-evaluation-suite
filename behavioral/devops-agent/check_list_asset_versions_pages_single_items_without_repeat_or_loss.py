"""list-asset-versions-pages-single-items-without-repeat-or-loss."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-versions-pages-single-items-without-repeat-or-loss"
GROUP = "asset-versions"
SERVICES = ["devops-agent"]

_EDITS = 3


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup callable: run ``undo`` and raise unless AWS says the thing is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _await_versions(agent, space: str, asset: str, count: int, budget_s: float = 60.0) -> None:
    """Poll an unpaged ListAssetVersions until it holds ``count`` versions."""
    deadline = time.monotonic() + budget_s
    while True:
        held = agent.list_asset_versions(agentSpaceId=space, assetId=asset)["items"]
        if len(held) >= count:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAssetVersions held {len(held)} of {count} versions after {budget_s}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Walking ListAssetVersions one item per page follows each nextToken to a last page with
    none, and together the pages hold every version the asset was given exactly once.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-dva-pages-"), tags={"sim2real": "list-asset-versions-pages"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_agent_space(agentSpaceId=space),
                                     "ResourceNotFoundException"))

    asset = agent.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": "paged versions", "description": "one file edited several times"},
        content={"file": {"path": "notes.json", "body": {"text": '{"edit": 0}'}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_asset(agentSpaceId=space, assetId=asset),
                                     "ResourceNotFoundException"))

    for n in range(1, _EDITS + 1):
        agent.update_asset_file(agentSpaceId=space, assetId=asset, path="notes.json",
                                content={"text": f'{{"edit": {n}}}'})
    expected = list(range(1, _EDITS + 2))

    current = agent.get_asset(agentSpaceId=space, assetId=asset)["asset"]["version"]
    assert current == expected[-1], f"GetAsset reports version {current!r}, expected {expected[-1]}"

    _await_versions(agent, space, asset, len(expected))

    seen: list[int] = []
    page_sizes: list[int] = []
    token = None
    for _ in range(len(expected) + 2):
        kwargs = {"agentSpaceId": space, "assetId": asset, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = agent.list_asset_versions(**kwargs)
        page_sizes.append(len(page["items"]))
        seen.extend(item["version"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"still handed a nextToken after {len(page_sizes)} pages; versions so far {seen!r}"
    assert all(size <= 1 for size in page_sizes), f"maxResults=1 pages held {page_sizes!r} items"
    assert len(seen) == len(set(seen)), f"a version was repeated across pages: {seen!r}"
    assert sorted(seen) == expected, f"pages held versions {seen!r}, expected each of {expected!r} once"

    whole = agent.list_asset_versions(agentSpaceId=space, assetId=asset)
    unpaged = [item["version"] for item in whole["items"]]
    assert "nextToken" not in whole, f"an unpaged listing of {len(expected)} versions handed a nextToken"
    assert sorted(unpaged) == expected, (
        f"a single-page listing held versions {unpaged!r}, expected each of {expected!r} once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
