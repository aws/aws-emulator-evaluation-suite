"""list-asset-versions-rejects-unissued-next-token."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-versions-rejects-unissued-next-token"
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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check, quoting it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssetVersions refuses a nextToken it never issued, while the token it did issue for
    the same asset still returns that asset's next page.
    """
    agent = ctx.client("devops-agent")
    space = agent.create_agent_space(
        name=ctx.unique_name("sim2real-dva-token-"), tags={"sim2real": "list-asset-versions-token"}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_agent_space(agentSpaceId=space),
                                     "ResourceNotFoundException"))

    asset = agent.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": "token probe", "description": "two versions to page over"},
        content={"file": {"path": "plan.json", "body": {"text": '{"draft": 1}'}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: agent.delete_asset(agentSpaceId=space, assetId=asset),
                                     "ResourceNotFoundException"))
    agent.update_asset_file(agentSpaceId=space, assetId=asset, path="plan.json",
                            content={"text": '{"draft": 2}'})

    _await_versions(agent, space, asset, 2)
    first = agent.list_asset_versions(agentSpaceId=space, assetId=asset, maxResults=1)
    issued = first.get("nextToken")
    assert issued, f"a 1-item page of a 2-version asset carried no nextToken: {first['items']!r}"

    forged = base64.b64encode(json.dumps({"version": 1, "offset": 1}).encode()).decode()
    assert forged != issued, "the made-up token happens to equal the issued one"
    code, message = _refusal(lambda: agent.list_asset_versions(
        agentSpaceId=space, assetId=asset, maxResults=1, nextToken=forged))
    assert (code, message) == ("ValidationException", "The provided NextToken is invalid or corrupted."), (
        f"an unissued nextToken was answered {code}: {message!r}"
    )

    rest = agent.list_asset_versions(agentSpaceId=space, assetId=asset, maxResults=1, nextToken=issued)
    versions = sorted(item["version"] for item in first["items"] + rest["items"])
    assert versions == [1, 2], f"the issued token's two pages held versions {versions!r}, expected [1, 2]"
    assert "nextToken" not in rest, "the last page of a 2-version asset still handed a nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
