"""list-asset-types-one-item-pages-match-the-single-page-listing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-asset-types-one-item-pages-match-the-single-page-listing"
GROUP = "pagination"
SERVICES = ["devops-agent"]


def _one_by_one(client):
    """Asset type summaries in the order ListAssetTypes pages them at maxResults=1."""
    summaries, token = [], None
    for _ in range(60):
        args = {"maxResults": 1}
        if token:
            args["nextToken"] = token
        reply = client.list_asset_types(**args)
        assert len(reply["items"]) <= 1, f"a maxResults=1 page held {len(reply['items'])} types"
        summaries.extend(reply["items"])
        token = reply.get("nextToken")
        if not token:
            return summaries
    raise AssertionError(f"ListAssetTypes still issued a nextToken after 60 pages ({len(summaries)})")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Paging ListAssetTypes one type at a time returns exactly the types and descriptions of
    a single full page, none repeated or lost, and the last page carries no nextToken.
    """
    client = ctx.client("devops-agent")
    full = client.list_asset_types(maxResults=100)
    assert "nextToken" not in full, f"a 100-item page did not hold every asset type: {full!r}"
    whole = {s["assetType"]: s["description"] for s in full["items"]}
    assert len(whole) >= 2, f"ListAssetTypes listed {len(whole)} type(s); paging needs two or more"

    paged = _one_by_one(client)
    names = [s["assetType"] for s in paged]
    assert len(names) == len(set(names)), f"one-item pages repeated a type: {sorted(names)!r}"
    by_page = {s["assetType"]: s["description"] for s in paged}
    assert by_page == whole, (
        f"one-item pages listed {sorted(by_page)!r}, the single page {sorted(whole)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
