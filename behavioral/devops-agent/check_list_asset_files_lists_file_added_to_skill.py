"""list-asset-files-lists-file-added-to-skill."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-files-lists-file-added-to-skill"
GROUP = "asset-files"
SERVICES = ["devops-agent"]

_SKILL_MD = (
    "---\n"
    "name: queue-backlog-triage\n"
    "description: Steps for triaging a growing queue backlog.\n"
    "---\n\n"
    "# Queue backlog triage\n\nCheck the oldest message age first.\n"
)
_REFERENCE = "references/thresholds.md"


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup callable: run ``undo`` and raise unless AWS says the thing is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _paths(agent, space: str, asset: str, **version) -> list[str]:
    """Every path ListAssetFiles returns, following nextToken to the last page."""
    paths: list[str] = []
    token = None
    for _ in range(20):
        kwargs = {"agentSpaceId": space, "assetId": asset, **version}
        if token:
            kwargs["nextToken"] = token
        page = agent.list_asset_files(**kwargs)
        paths.extend(item["path"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return paths
    raise AssertionError(f"ListAssetFiles still paging after 20 pages; paths so far {paths!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A file CreateAssetFile adds to a skill is listed by ListAssetFiles beside the skill's
    original file, once each, while the version from before the add still lists only the original.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-dva-files-"), tags={"sim2real": "list-asset-files"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_agent_space(agentSpaceId=space),
                                     "ResourceNotFoundException"))

    asset = agent.create_asset(
        agentSpaceId=space, assetType="skill",
        metadata={"name": "queue-backlog-triage", "description": "Steps for triaging a growing queue backlog.",
                  "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": _SKILL_MD}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_asset(agentSpaceId=space, assetId=asset),
                                     "ResourceNotFoundException"))

    before = _paths(agent, space, asset)
    assert before == ["SKILL.md"], f"a new skill lists files {before!r}, expected ['SKILL.md']"

    added = agent.create_asset_file(agentSpaceId=space, assetId=asset, path=_REFERENCE,
                                    content={"text": "oldest message age > 300 s pages"})
    assert added["file"]["version"] == 2, f"adding a file produced asset version {added['file']!r}, expected 2"

    deadline = time.monotonic() + 60
    while True:
        after = _paths(agent, space, asset)
        if _REFERENCE in after:
            break
        assert time.monotonic() < deadline, f"{_REFERENCE} never listed in 60s; listed {after!r}"
        time.sleep(1)
    assert sorted(after) == sorted(["SKILL.md", _REFERENCE]), (
        f"after adding a file the skill lists {after!r}, expected SKILL.md and {_REFERENCE} once each"
    )
    pinned = _paths(agent, space, asset, assetVersion=1)
    assert pinned == ["SKILL.md"], f"version 1, written before the add, now lists {pinned!r}"

    read = agent.get_asset_file(agentSpaceId=space, assetId=asset, path=_REFERENCE)["file"]
    assert read["content"]["text"] == "oldest message age > 300 s pages", (
        f"the added file reads back as {read['content']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
