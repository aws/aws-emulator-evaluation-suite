"""update-asset-rejected-after-delete-and-listing-keeps-only-the-survivor."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asset-rejected-after-delete-and-listing-keeps-only-the-survivor"
GROUP = "asset-lifecycle"
SERVICES = ["devops-agent"]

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


def _listed(agent, space: str) -> dict:
    """assetId -> version of every artifact asset ListAssets reports in ``space``, across all pages."""
    found, token, seen = {}, None, set()
    while True:
        page = agent.list_assets(agentSpaceId=space, assetType="artifact", maxResults=1,
                                **({"nextToken": token} if token else {}))
        for item in page["items"]:
            assert item["assetType"] == "artifact", f"the artifact filter listed {item!r}"
            found[item["assetId"]] = item["version"]
        token = page.get("nextToken")
        if not token:
            return found
        assert token not in seen, f"ListAssets handed back a continuation token it had already issued: {found!r}"
        seen.add(token)


def _artifact(agent, space: str, label: str) -> str:
    asset = agent.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": label, "description": f"{label} in the listing"},
        content={"file": {"path": f"{label}.json", "body": {"text": '{"kept": true}'}}},
    )["asset"]["assetId"]
    assert _ASSET_ID.fullmatch(asset), f"CreateAsset minted an assetId of length {len(asset)} off its pattern"
    return asset


def _assert_not_found(got, asset: str, doing: str) -> None:
    code, message = got
    assert code == "ResourceNotFoundException", f"{doing} answered {code!r}"
    assert message.startswith(_NOT_FOUND) and message.endswith(asset), f"{doing} said {message!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once an asset is deleted, UpdateAsset on it is refused as not found and does not bring it back:
    ListAssets keeps listing only the sibling, whose own update still succeeds.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-behav-dvagent-del-"), tags={"sim2real": "behav"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: agent.delete_agent_space(agentSpaceId=space), "ResourceNotFoundException"))
    assert _SPACE_ID.fullmatch(space), f"CreateAgentSpace minted an agentSpaceId of length {len(space)} off its pattern"

    doomed = _artifact(agent, space, "doomed")
    ctx.on_cleanup(_teardown(lambda: agent.delete_asset(agentSpaceId=space, assetId=doomed),
                             "ResourceNotFoundException"))
    survivor = _artifact(agent, space, "survivor")
    ctx.on_cleanup(_teardown(lambda: agent.delete_asset(agentSpaceId=space, assetId=survivor),
                             "ResourceNotFoundException"))

    # A new space may already hold assets of its own; they must pass through unchanged.
    before = _listed(agent, space)
    assert before.get(doomed) == 1 and before.get(survivor) == 1, f"ListAssets before the delete reported {before!r}"
    others = {k: v for k, v in before.items() if k not in (doomed, survivor)}

    renamed = agent.update_asset(agentSpaceId=space, assetId=doomed,
                                 metadata={"title": "doomed renamed", "description": "updated once"})["asset"]
    assert renamed["version"] == 2, f"updating the live asset reported version {renamed['version']!r}"

    agent.delete_asset(agentSpaceId=space, assetId=doomed)

    _assert_not_found(_refusal(lambda: agent.update_asset(
        agentSpaceId=space, assetId=doomed, metadata={"title": "doomed again", "description": "too late"})),
        doomed, "updating the deleted asset")
    _assert_not_found(_refusal(lambda: agent.get_asset(agentSpaceId=space, assetId=doomed)),
                      doomed, "reading the deleted asset after the refused update")

    after = _listed(agent, space)
    assert after == {**others, survivor: 1}, f"ListAssets after the refused update reported {after!r}"

    kept = agent.update_asset(agentSpaceId=space, assetId=survivor,
                              metadata={"title": "survivor renamed", "description": "updated once"})["asset"]
    assert kept["version"] == 2, f"updating the surviving asset reported version {kept['version']!r}"
    title = agent.get_asset(agentSpaceId=space, assetId=survivor)["asset"]["metadata"].get("title")
    assert title == "survivor renamed", f"the surviving asset's title reads {title!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
