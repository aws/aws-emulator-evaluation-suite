"""list-assets-rejects-unissued-next-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["devops-agent"]

_NOT_A_CURSOR = "bm90LWEtcmVhbC1hc3NldC1jdXJzb3I"


def _refused_with(call):
    """Code and message call() is refused with; raises if the service accepts it."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted: {reply!r}")


def _teardown(undo, *not_found: str):
    """Run undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(svc, space):
    """Every assetId ListAssets yields when its own cursors are followed one item at a time."""
    ids, token = [], None
    for _ in range(40):
        kwargs = {"nextToken": token} if token else {}
        page = svc.list_assets(agentSpaceId=space, maxResults=1, **kwargs)
        ids.extend(i["assetId"] for i in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError(f"ListAssets still offered a next page after 40 pages ({len(ids)} ids)")


def _listed(svc, space, asset, budget_s=60.0):
    """Walk the listing until it includes asset; a new asset may show up late."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _walk(svc, space)
        if asset in ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"the stored asset never appeared across {len(ids)} listed ids")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssets reaches a stored asset by following the cursors it issues, and refuses a
    nextToken it never issued; the refused call leaves the listing as it was.
    """
    svc = ctx.client("devops-agent")
    space = svc.create_agent_space(
        name=ctx.unique_name("sim2real-asset-cursor-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda s=space: svc.delete_agent_space(agentSpaceId=s),
                             "ResourceNotFoundException"))

    asset = svc.create_asset(
        agentSpaceId=space, assetType="artifact",
        metadata={"title": "cursor subject", "description": "listed through issued cursors"},
        content={"file": {"path": "subject.json", "body": {"text": "{\"subject\": true}"}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_teardown(lambda s=space, a=asset: svc.delete_asset(agentSpaceId=s, assetId=a),
                             "ResourceNotFoundException"))

    before = _listed(svc, space, asset)
    assert len(before) == len(set(before)), f"the issued cursors repeated an asset: {len(before)} ids"

    got = _refused_with(lambda: svc.list_assets(agentSpaceId=space, maxResults=1,
                                                nextToken=_NOT_A_CURSOR))
    assert got == ("ValidationException", "The provided NextToken is invalid or corrupted."), (
        f"an unissued nextToken answered {got!r}"
    )

    after = _walk(svc, space)
    assert sorted(after) == sorted(before), (
        f"the listing changed across the refused page: {len(before)} ids before, {len(after)} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
