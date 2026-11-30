"""list-asset-versions-shows-each-edit-as-a-new-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-versions-shows-each-edit-as-a-new-version"
GROUP = "asset-versions"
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


def _versions_until(agent, space: str, asset: str, wanted: int, budget_s: float = 60.0) -> list[dict]:
    """Every listed version, polled until version ``wanted`` is among them."""
    deadline = time.monotonic() + budget_s
    while True:
        items: list[dict] = []
        token = None
        for _ in range(20):
            kwargs = {"agentSpaceId": space, "assetId": asset}
            if token:
                kwargs["nextToken"] = token
            page = agent.list_asset_versions(**kwargs)
            items.extend(page["items"])
            token = page.get("nextToken")
            if not token:
                break
        if any(item["version"] == wanted for item in items):
            return items
        if time.monotonic() > deadline:
            listed = sorted(item["version"] for item in items)
            raise AssertionError(f"version {wanted} never listed in {budget_s}s; listed {listed!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each UpdateAssetFile adds exactly one version to ListAssetVersions, numbered one past the
    last, and a later version is never stamped as created before an earlier one.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-dva-raw-"), tags={"sim2real": "list-asset-versions-raw"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_agent_space(agentSpaceId=space),
                                     "ResourceNotFoundException"))

    asset = agent.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": "runbook draft", "description": "edited in place"},
        content={"file": {"path": "runbook.json", "body": {"text": '{"steps": 1}'}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_asset(agentSpaceId=space, assetId=asset),
                                     "ResourceNotFoundException"))

    listed = _versions_until(agent, space, asset, 1)
    assert [i["version"] for i in listed] == [1], f"a new asset lists versions {listed!r}, expected [1]"

    for wanted, text in ((2, '{"steps": 2}'), (3, '{"steps": 3}')):
        made = agent.update_asset_file(agentSpaceId=space, assetId=asset, path="runbook.json",
                                       content={"text": text})["file"]["version"]
        assert made == wanted, f"edit produced version {made!r}, expected {wanted}"
        listed = _versions_until(agent, space, asset, wanted)
        numbers = sorted(i["version"] for i in listed)
        assert numbers == list(range(1, wanted + 1)), (
            f"after edit {wanted - 1} the listing holds versions {numbers!r}, expected 1..{wanted}"
        )

    by_number = {i["version"]: i for i in listed}
    for older, newer in ((1, 2), (2, 3)):
        assert by_number[older]["createdAt"] <= by_number[newer]["createdAt"], (
            f"version {newer} createdAt {by_number[newer]['createdAt']!r} precedes "
            f"version {older} createdAt {by_number[older]['createdAt']!r}"
        )

    middle = agent.get_asset_file(agentSpaceId=space, assetId=asset, path="runbook.json",
                                  assetVersion=2)["file"]
    assert middle["content"]["text"] == '{"steps": 2}', (
        f"listed version 2 reads back as {middle['content']!r}, expected the second edit's text"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
